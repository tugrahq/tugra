# Decisions

Status: the decisions below are in force. Last updated 2026-12-23.

| Decision | Choice | Reason |
|---|---|---|
| Language | Go backend, TypeScript web, one binary | low footprint, simple deployment |
| Admin panel | React single-page app in TypeScript, built with Vite, embedded in the binary, with a server-side session | see [Admin panel](#admin-panel) |
| Database | external PostgreSQL only | one dependency to operate |
| Redis | no | the load tests showed no need, see [Redis](#redis) |
| Tenancy | one user belongs to one tenant | clear isolation, simple model |
| Authorization | tenant-level RBAC, permissions optional on roles | matches how applications are built |
| Predefined roles and templates | none | they differ per project and domain |
| Login identifier | email or username | on-premise users may have no email |
| Custom user fields | `metadata` JSON | avoids a second user table in applications |
| Integration | direct API and OpenID Connect | own UI for your apps, SSO for off-the-shelf apps |
| OpenID Connect library | `zitadel/oidc`, without a fork | see [OpenID Connect library](#openid-connect-library) |
| Sign-in page | minimal, optional, replaceable | no theme system to maintain |
| Permission checks | claims in the access token | no call to Tugra per request |
| Machine access | `client_credentials` | standard; no separate API key system |
| Declarative config | ownership and lock, never delete | protects data created at runtime |
| SDKs | HTTP API first | works from every language |
| HTTP and data access | standard `net/http`, `pgx` with `sqlc`, `goose` migrations, no ORM | few dependencies, explicit SQL |
| UI and docs language | Docs in English; the pages, emails and panel also in other languages, English first and the fallback | global project; own message catalogs, plural rules of `golang.org/x/text`, no i18n library (the panel has its own catalog files and a small helper with `Intl`) ([languages](guides/languages.md)) |
| Repository | single repository, Helm chart published as OCI | UI and API change together |
| CI | GitHub Actions, SonarCloud | public contributions, no private infrastructure |
| License | Apache-2.0 for the whole repository | no doubt about what a user may do, and no company policy that bans the license |
| Contributions | DCO sign-off, no CLA; the `dco` CI job checks every commit of a pull request | trust over relicensing rights |
| Releases | release-please from Conventional Commits; a maintainer merges the release pull request; the image goes to `ghcr.io/tugrahq/tugra` for amd64 and arm64 | the commit history is the change log, and a release is one reviewed merge |
| Versions | Semantic versioning from 1.0: what [docs/versioning.md](versioning.md) lists as covered does not break in 1.x, a name is deprecated for two minor releases and six months, migrations only add inside a major version, and the latest minor line gets security fixes. See [What v1.0 promises](#what-v10-promises) | users build on the API, the claims and the file, so the promise is written down and tested |
| Dependency updates | Renovate (Mend hosted), all updates merge automatically when checks pass, after three days | stay current without manual work; the delay guards against bad releases |
| PostgreSQL version | the major in the CI service images and in the docs (18) is raised by hand, together; Renovate bumps only minor and patch | a major needs a migration test and a docs change |

## Further decisions

- Application permissions can be assigned by anyone who manages roles. The "you cannot grant what you do not hold" rule covers only `tugra:` permissions, otherwise a user manager could not create custom roles.
- System clients exist for automation, such as creating tenants from code.
- A tenant-level SMTP block overrides the system one.
- The encryption key is rotated with settings, not a command: `TUGRA_ENCRYPTION_KEY` encrypts, `TUGRA_ENCRYPTION_DECRYPT_KEYS` only decrypt, and a maintenance task re-encrypts stored values. Rate limit counters are keyed with the current key only and reset in a rotation; CSRF tokens are accepted under every configured key. A new stored secret must be added to the re-encryption task and to `tugra_encryption_values_pending`.
- A system administrator who has lost their MFA device is reset from the command line. A tenant user is reset by someone with `tugra:users:write`.
- TOTP uses SHA-1, 6 digits and 30 seconds, which every authenticator app supports, and accepts one step of clock skew each way. A code works once. After 5 wrong codes a user is locked out for an hour. This limit is separate from the password limit, so a new sign-in does not reset it.
- Tokens carry `amr` (RFC 8176): `pwd`, or `pwd`, `otp` and `mfa` after a second factor. It is stored in the session row and repeated by every refresh, so a refresh cannot upgrade or lose it. Machine tokens have none.
- A second step of the direct API is a one-time token (purpose `mfa_challenge`) bound to the tenant, user, client and audience, with one open challenge per user. A wrong code does not use it up, a right one does. A direct API client sets up or removes a factor only with a password and an open session of the user and the client, so a password alone cannot plant a factor; where it is still possible (a password gives a session, or the first enrolment under `required`) is written in [tokens.md](tokens.md#second-factor).
- The browser asks for the second factor itself, also behind a custom `login_url` (owner decision): the accept call of the application does not skip it. The step is a one-time token (purpose `mfa_step`) bound to the browser by a cookie, and no single sign-on session or cookie exists before the code is right. The single sign-on session stores `amr` (expand-only column, default `pwd`), the authorization endpoint treats a session without `mfa` as unusable when the user needs a second factor, and `prompt=none` then answers `login_required`. For a custom login the `auth_time` is the time of the code.
- ID tokens carry `amr` too, the same as the access token, so an application that only reads the ID token can see that a second factor was used.
- The QR code is made on the server with `rsc.io/qr` (BSD licence, no dependencies of its own) as an inline SVG image, so the pages need no script and `img-src data:` is all they allow. A wrong code at the set-up makes a new key, because the key cannot be shown again. Setting up or removing a factor on the self-service page needs the password, and removing also a code, so an open session alone is not enough.
- The first factor under `required` needs a second proof besides the password (owner decision after the second security review). Before, whoever had the password of a user without a factor could set the factor up, sign in with it and lock the user out. Now `enroll` and `confirm` need an enrolment code: eight digits, 10 minutes, once, 5 wrong tries, a keyed HMAC at rest, bound to the user and the tenant, and tied to the sign-in that proved it (so a code typed in one sign-in is no use in another). Three sources: the verified email of the user through the existing mail queue (a message of a new kind with static text and no link), an administrator (management API or `tugra mfa enrol-code`; shown once), and accepting an invitation (it proves the email address, so the set-up follows with no code and signs nobody in). A user without a verified address, or a tenant without a working email server, gets the code from an administrator. The management endpoint needs `tugra:users:write`, the right of the reset of a factor, and takes the same escalation rules and the management lock: whoever may reset the factor of a user may already make them set up a new one, so a new right would have the same reach and one more thing to grant. `optional` is unchanged, and a user who has a factor is not touched. The proof lives in a table of its own (`mfa_enrolment_codes`, one row per user, migration `00038`, expand only) and not in the one-time token table, because it has a count of wrong tries that survives a restart and a second hash, and because a user needs one at a time. Replacing a factor still needs the current factor.
- The policy `off`, `optional` or `required` is a column of the tenant, and of the row `system` for the system realm. It is a setting like the others: the management API (`mfa` in the settings, a request without it keeps the value, so an older caller cannot turn it off) and the file (`tenants[].settings.mfa`, `system.settings.mfa`). A user who has a factor is asked for it under every policy.
- When a policy becomes `required` (owner decision), refresh tokens that exist keep working until they expire, and the next sign-in asks for a second factor. Nothing ends sessions when the policy changes. The single sign-on session of a browser is the exception, because the authorization endpoint already asks again when a session has no second factor. An administrator who wants everybody to sign in again ends the sessions of the users.
- A sign-in opens its session only if nothing ended the sessions of the user after the sign-in read the user (#415). `users.session_epoch` counts every such end (password change or reset, suspension, reset of the second factor, ending all sessions), the second-factor challenges and login steps keep the value of the first step, and the statement that inserts a session compares it. A password change that proved the old password follows the same rule.
- A `system.settings` block of the file is owned as a whole: it replaces the settings of the system realm and locks them, like an `smtp` block, with no `adopt`, because the realm always exists. The ownership table has the new kind `settings` for it (migration `00032`, expand only). The settings of a tenant stay owned with the tenant.
- System administrators and system clients live in a system realm with its own issuer and keys.
- The management API accepts only tokens for the `tugra` audience, and only clients with `management_api: true` can request them. The one addition is the session of the admin panel, see [Admin panel](#admin-panel).
- Access tokens follow RFC 9068.
- Each client lists its grants. `direct_sign_in` is off unless enabled.
- Only a system administrator or the configuration file can change a client that has `login_url` or management access, or is the `login_client` of another.
- Redirect URIs are `https`, or `http` for a loopback host (any port), without fragment or wildcard, and compared exactly. Custom schemes are not supported.
- Taking over an existing object from the file needs `adopt: true`.
- Released clients keep working; `disabled: true` cuts access.
- License identifier: `Apache-2.0`. Releases before the change (v0.1.0 to v0.10.0) were published under AGPL-3.0-or-later and stay under that license.

- The GitHub organization is `tugrahq`; the Go module path is `github.com/tugrahq/tugra`.

## Admin panel

Decided in [#151](https://github.com/tugrahq/tugra/issues/151). The panel is built: sign-in, session and the screens for users, sessions, invitations, roles, permissions, clients, tenants, settings, SMTP and the audit log.

- The panel is a React single-page app in TypeScript, embedded with `go:embed` and served by the binary.
- The binary signs the administrator in and keeps the session in an `HttpOnly` cookie. The management API also accepts that session, so the browser never holds a token. A request that uses the cookie to change something needs CSRF protection.
- The system realm needs no authorization endpoint and no client for it: the panel has its own sign-in.
- The built-in sign-in pages stay server-rendered, without JavaScript.
- The owner approves a design before the screens are built.

Reasons: it keeps one binary and the TypeScript choice, the business rules stay in the management API, and the API is not opened to tokens held by scripts.

Not chosen:

- Server-rendered Go pages: no Node toolchain, but richer screens are harder, and the permission checks of the API would have to be shared with the pages.
- A single-page app that holds the token: it needs a browser sign-in that issues `tugra` tokens and sign-in pages for the system realm, and scripts could read the token, which cannot be refreshed.

### Panel sign-in and session

Decided in [#163](https://github.com/tugrahq/tugra/issues/163).

- The panel's own endpoints are under `/api/v1/panel/` and exist only when the panel is on. The management API accepts the session cookie, only when a request has no `Authorization` header, and treats the session's realm like a token's realm. It is the only exception to "tokens only".
- The session is 32 random bytes in a cookie, `__Host-tugra_panel` (`Secure`, `HttpOnly`, `SameSite=Strict`, path `/`, no domain). `__Host-` needs the path `/`, so under a public URL with a path prefix the cookie is `__Secure-tugra_panel` with the prefix as its path, and on plain HTTP at a loopback address it has no prefix and is not `Secure`. Only the SHA-256 of the token is stored, in `panel_sessions`, in its own table so that a session of one tenant cannot be mistaken for another.
- CSRF: the token is an HMAC (the keys of the instance, with rotation) over the realm and the session id, so it needs no storage. It goes in `X-CSRF-Token`. The page learns it from the sign-in answer or from `GET /api/v1/panel/session` and keeps it in memory only. Besides the token, every request with the cookie must not say `Sec-Fetch-Site` other than `same-origin` (`none` is allowed for reads), and a change must have `Sec-Fetch-Site: same-origin` or an `Origin` that is the public URL. This is the same `SameOrigin` check as the built-in pages.
- Timeouts are 30 minutes idle and 8 hours absolute, fixed in the code. Use is noted at most once a minute. A request after the time is refused at once; the maintenance task records the end (`panel.session_end`) once for each session, on any replica.
- Qualifying: the system realm's users always; a tenant's user needs at least one `tugra:` permission. A tenant is named in the path of the page, `/admin/t/<tenant>`. A user without access gets the answer of a wrong password.
- The QR code of the second factor is drawn by the page from SVG path data, because the panel's policy allows no `data:` images.

Not chosen: the double-submit cookie (a second cookie to keep apart) and a token in `localStorage` (scripts could read it).

### Panel build

- Vite builds the app, npm with a committed lock file installs it, and install scripts do not run.
- Built assets are not committed. The `Dockerfile` and CI build them from source. The repository holds only a placeholder, so `go build` from a clean checkout needs no Node and gives a binary that says the panel was not built. The release image holds the built panel.
- The panel is served at `/admin/`, and `TUGRA_PANEL_ENABLED=false` turns it off. The web project has no component library and no linter beyond the strict TypeScript check; the dependencies are React, React DOM, Vite, TypeScript, the Vite React plugin, Vitest and the type packages of React. The Node major is raised by hand, together with CI and the `Dockerfile`.
- Committing the assets was not chosen: generated files cannot be reviewed, and a dependency update would leave them stale.

## Personal access tokens

Details are in [the guide](guides/personal-access-tokens.md). Where that page is silent:

- **One entry.** A token enters `Authenticator.Authenticate` once, after a prefix check and before JWT parsing, so the management API and UserInfo accept it with no second path.
- **Never more than the user.** A token stores scopes, and what it may do is those scopes minus whatever the user lost. A role that is removed takes the permission from the token at once.
- **Not for the system realm.** Setting it `on` for the system realm is refused, and a token of it is never valid, so `Principal.System()` is never true for a token.
- **SCIM stays for clients.** The bearer of SCIM is a client credential. A token is refused there.
- **Tokens do not manage tokens.** A token cannot make, list or revoke tokens, or it would outlive its own limit.
- **Only failures are limited.** The rate limit counts wrong tokens by address and by token id. A right token costs one read.
- **Maximum 0.** `personal_access_token_max_days: 0` means no maximum and allows `never_expires`.

## Roles-only token claims

Tokens carry `roles` and `permissions` by default. A tenant with many permissions per role gets large tokens, so the tenant setting `token_claims` can be `roles_only`. Details are in [tokens.md](tokens.md#roles-only). Where that page is silent:

- **Left out, not empty.** With `roles_only` the `permissions` claim is absent. An empty list would say that the user has no permissions, and an application that only checks the list would deny everything or, worse, a library that treats a missing claim as "unknown" would be handed a wrong answer. Absent says "not in this token".
- **The management audience is not touched.** Tokens for `tugra` keep their `tugra:` permissions. The setting is about the application's permissions, and a management token never carries those. The management API reads the permissions from the database anyway.
- **One switch for every token.** Access token, ID token, UserInfo and machine tokens follow the same value, so an application cannot see two shapes for one user. There is no per-client override: a client that needs permissions can resolve them from the roles like the others.
- **No introspection added.** The planned alternative, to resolve permissions by introspection, needs an endpoint that Tugra does not have (see [Tokens](tokens.md#verifying-access-tokens)). `GET .../roles` of the management API lists the roles with their permissions, for an application that wants to load the mapping.
- **Name and values.** `token_claims` with `roles_and_permissions` and `roles_only`, so a third value can come without a new setting. The admin panel shows it as an on/off switch, "Permissions in tokens". An empty value in a replacing request keeps the current one, as for `account_page`.
- **Storage.** A `text` column with a check on tenants, default `roles_and_permissions`, so a replica of the previous release keeps putting both claims in until it is upgraded.

## Account lockout by address

A lock of 5 attempts for each account lets anybody who knows a login keep its owner out for ever, with one request every 15 minutes from anywhere. The counters are now of two kinds:

- **Per account and address** (an IPv4 address or an IPv6 /64): 5 attempts in 15 minutes. This is the old limit, so a single source is not allowed one guess more than before.
- **Per account, over all addresses:** 50 attempts in 15 minutes, 10 times as many. One address cannot reach it before the first limit stops it, so it takes about 10 addresses. Its lock is skipped by an address that signed in to the account with a right password in the last 30 days (a marker row without attempts, written only after the password was checked, kept 30 days). Such an address still has its own 5 attempts.

Why 10: a person mistypes a few times a day, so 5 for one place is plenty; a number near it would let a few addresses lock an account. Fifty is 4,800 guesses a day for the account, which is nothing for a password of the length that Tugra requires, and the limit of the address and of the realm come first for a bot that has to hide in one place. What is lost is the old bound of 5 guesses in all for an attacker with many addresses. The price of the marker is that a user who signs in from a new address while somebody guesses against the account sees a `429` for up to 15 minutes. Nothing else tells the real user from the attacker without a device cookie, which a sign-in from a new browser does not have.


Phase 2 added these. Details are in [tokens.md](tokens.md).

- A browser sign-in makes one single sign-on session. The client sessions started from it point to it; `sid` stays the id of the client session.
- The system realm has no authorization endpoint, sign-in pages or email flows.
- `request`, `request_uri` and `registration` are refused, and discovery says so. `claims` and `acr_values` are ignored, as OpenID Connect makes them voluntary. Discovery says `claims_parameter_supported` is `false`, and there is no `acr` claim.
- A client asks its users for consent only if `require_consent` is set ([Consent](tokens.md#consent)). It is off by default, because an administrator registers every client and most are the administrator's own applications. A relying party that sends `prompt=consent` to get `offline_access` keeps working: a client without the setting ignores it.
- Consent is checked twice: at the authorization endpoint, before a code, and where a session is made or refreshed, so that no other path can issue tokens without a grant. For the same reason `require_consent` cannot be combined with `direct_sign_in`, which has no browser to ask in.
- The built-in pages cannot be framed, so `prompt=none` in a hidden frame does not work. CORS is limited to the origins of the redirect URIs of the client.
- Cookies and every link in redirects and emails come from `TUGRA_PUBLIC_URL`, never from the request.
- A refresh issues a new ID token without a `nonce`. `argocd login --sso` needs it.
- Sign-out is RP-initiated logout, and back-channel logout tells the clients, see [Back-channel logout](tokens.md#back-channel-logout) and the [conformance notes](#back-channel-logout).
- A password reset link also goes to an unverified address, see [Password reset](tokens.md#password-reset). Using it cleans the account like the link of an identity does (without the password, which it sets).

## Back-channel logout

Conformance notes for [OpenID Connect Back-Channel Logout 1.0](https://openid.net/specs/openid-connect-backchannel-1_0.html). How it works is in [tokens.md](tokens.md#back-channel-logout).

- A database trigger on `sessions` queues one entry when a client session gets `ended_at` and had the `openid` scope and its client has an address. Every way to end a session passes there, in the same transaction, so a new way cannot forget it, and deleting or disabling a user (which ends the sessions first) is covered before any row is removed. The queue has no foreign key to users, so an entry survives a purge of the user.
- `sub` and `sid` are always in the token, so `backchannel_logout_session_required` changes only what discovery and the client record say. The token has `exp` (two minutes), which the specification allows. It has no `nonce`.
- One token per ended client session, with the `sid` of that session. Sessions with `offline_access` are not ended when the sign-in runs out, so they send nothing then.
- A sign-in that ran out is found by the maintenance task, which does not audit it. Delivery there is late by up to one run (about a minute). RP-initiated logout, administrators and password changes queue at once.
- `4xx` is final except `408` and `429`; `5xx`, timeouts and connection errors are retried, up to six attempts and 10 minutes. A redirect is a failure, not followed. The audit event gives a class as the reason and never the answer of the application, so the log cannot be used to read internal services.
- The address is an `https` URL (or `http` for loopback, where the operator allows it), without user information or fragment. It is checked when saved (management API, declarative file) with the rules of `internal/egress`, and at each request.
- An application that misses a token (after the window, or while it was down) still holds its session until it ends by itself. This is the usual limit of back-channel logout.

## What v1.0 promises

Decided for the release `v1.0.0`. [docs/versioning.md](versioning.md) is the full text, and this is the reasoning.

- **Stable from 1.0, a break needs 2.0:** the management API (paths, methods, fields, error codes, `docs/openapi.json`), the direct sign-in API, OAuth 2.0 and OpenID Connect behavior (endpoints, grants, token claims, discovery), the configuration file (`version: 1`), the `TUGRA_*` environment variables, the commands `tugra mfa`, `tugra config check` and `tugra version`, the metrics, the audit event names, the Helm chart values and the image (tags, binary path, port, user). Each of these is written down, and a check in CI or a test holds it: the OpenAPI document is generated from the code and compared, the dashboard test compares the metric names with the table, the upgrade test runs the old release on the new schema, and the chart has a values schema.
- **Not stable:** the panel endpoints under `/api/v1/panel/` and the screens of the panel, the markup and wording of the built-in pages and emails, log lines, the human text of an error, the database schema, the Go packages, the files of `examples/`, and what the documentation does not describe. Reasons: the panel and the binary are built together and shipped as one, so the only client of `/api/v1/panel/` is the panel of the same version, and an outside script that calls it has the management API with a token for the same work. Freezing the panel's own API would freeze its screens. The schema is Tugra's own, and the only supported way to touch it is the backup guide.
- **Metrics are covered**, although they are an operator surface: the dashboard and the alert rules of the project depend on the names, and CI checks every name in them against the table. A new metric is not a break.
- **Deprecation:** a deprecated name works for at least two minor releases and six months, is announced in the changelog and by a log warning or the headers `Deprecation` and `Sunset`, and goes only in a major release. Nothing is deprecated at 1.0.
- **Migrations only add** inside a major version, so the release before can run on the new schema and a rollback of one release works. The upgrade test proves it on every change.
- **Security fixes** go to the latest minor line and to the one before it. A fix is a patch release with an advisory. The previous line is fixed on a branch `release/X.Y`, made when the next minor is released, with patch releases only and the signing identity of its own branch, so a user of `1.1` is not forced to take the features of `1.2` to get a fix. The cost is a second line to test and a signing identity per branch, which the branch protection and the identity check of the documentation keep small. Older releases get none.
- **What 1.0 does not promise:** that nothing will be added, that the panel looks the same, that an old minor version is supported for ever, or that an external party reviewed it. A security fix may change behavior in a minor or patch release when there is no other way, and the release notes and the advisory say so.

Before 1.0, every `0.x` minor release could break these things, and the release notes said so. From `0.14.x` to `1.0.0` nothing is removed or renamed on purpose: 1.0.0 is the line of 0.14 declared stable, see [Upgrading from 0.14 to 1.0](versioning.md#upgrading-from-014-to-100).

## Security review before v1.0

This is the review that the condition "a security review before v1.0" asked for ([#80](https://github.com/tugrahq/tugra/issues/80)). It was an internal review. **An outside review has not been done**, and one is still welcome.

**Condition met.** The decision that Tugra stays on 0.x until a security review is done is met: the review ran in two rounds, every finding of round two is fixed or accepted below with a reason, and round two found no critical and no high finding.

### Method

- **Who:** separate Claude reviewer sessions (the model that also helps to write Tugra), each with fresh context and no memory of the work, each with its own brief and area. This is an internal review: the reviewers and the authors are not independent people, and the same kind of model may share blind spots with the one that wrote the code. That is why an outside review is still wanted.
- **How:** each reviewer read the code and the documents and then attacked a running instance: the real binary and a real PostgreSQL, with real HTTP requests, a browser for the pages and the panel, and measurements of load. Each finding got an issue or a pull request with a test that fails before the fix, and the fix was measured again where it was a resource limit.
- **Round one, 2026-12-21, release 0.7.4:** three reviews of OAuth and sessions, of management authorization and tenancy, and of pages, mail and encryption. The findings were fixed in #146, #148, #149 and #150 and released in 0.7.4.
- **Round two, 2026-12-22, the 0.12.3 to 0.13.0 line:** three reviews of the panel, of MFA and sign-in, and of the surface that Phase 3 added (the workflows and the signing identity, the Dockerfile, the Helm chart, Docker Compose, the backup flow, the management API and tenant isolation). The findings are in issues #265, #266 and #267 and in the pull requests below. The fixes shipped in 0.13.0.
- **Inputs besides the reviewers:** CodeQL on every change, fuzz tests of the parsers, the dynamic scans of the nightly run (ZAP, Schemathesis, Trivy, gitleaks, see `.zap/rules.tsv` and CONTRIBUTING), and the security requirements and tests of [OpenID Connect library](#security-requirements).

### Scope

Token issuing and verification, the authorization code flow, sign-in, sessions and lockout, MFA (TOTP and the first enrolment), the management API and its escalation rules, tenant isolation, secrets at rest, logs and audit, email flows, the built-in pages, the panel, and the supply chain (workflows, signing, image, chart, Docker Compose, the backup flow).

### Result

No critical and no high finding in round two. The findings of round two were of medium and low severity. The table lists them by class. The findings of round one are in the pull requests named above. Details of how to use a weakness are not published here: the table has the class, the effect in one line and the fix.

| Class | Effect | Fixed or accepted | Where |
|---|---|---|---|
| The first second factor under the policy `required` needed only the password | Whoever held the password of a user without a factor could set up the factor and lock the real user out (medium) | Fixed: a one-time enrolment code is the second proof | #266, PR #277 |
| Anonymous failures wrote an audit row each | Unbounded growth of the audit table by an attacker (medium) | Fixed: a cap per address and realm with one summary event | #267, PR #270 |
| Sign-in work of anonymous callers starved the password hash slots | An administrator waited, or was refused, while many sources guessed (medium) | Fixed: bounded wait, reserved slots, a budget before the hash | #267, PR #273 |
| The authorization endpoint stored a sign-in request for each call | Unbounded growth of a table by anonymous callers (medium) | Fixed: limits per address and per tenant | #267, PR #276 |
| Wrong client secrets of the direct API were not limited | Guessing of client secrets was cheaper than at the token endpoint (low) | Fixed: the limit of the token endpoint, secrets of at least 32 characters | #267, PR #276 |
| Five wrong passwords from anywhere locked an account | A third party could keep a known user out of their account (medium) | Fixed: the limit counts per address first, the lock for all addresses comes at 10 times as many | #267, PR #278 |
| An unknown realm answered differently from a known one | Realms could be found out by timing and answer (low) | Fixed: a decoy hash and the same answer | #267, PR #270 |
| No `Permissions-Policy` and no cross-origin policies | Defence in depth missing (low) | Fixed, except the opener policy of the sign-in pages, see below | #263, PR #272 |
| An email change dropped pending security notices | The old address might not learn of a change (low) | Fixed: only mails with a link are dropped; the notices of a user are capped in rate | #265, PR #269 |
| Type errors of the configuration file quoted the start of a value | A fragment of a secret could reach a log (low) | Fixed: no value is quoted, one loader for startup and `config check` | #265, PR #269 |
| Weak encryption keys were accepted | An all-zero key would start (low) | Fixed: a key that is obviously not random is refused at start | #265, PR #269 |
| The DCO check matched bot names loosely, and checkouts kept credentials | Weak points of the CI (low) | Fixed: exact accounts, `persist-credentials: false` | #265, PR #269 |
| No network policy in the chart | No isolation of the pods by default (low) | Fixed: an optional `networkPolicy`, off by default | #265, PR #269 |
| The value rules of the API were not in the OpenAPI document | Clients could not see what the API enforces (low) | Fixed: the schema carries patterns, lengths and enums | #261, PR #279 |
| Base images were not pinned | A moved tag could change the image (low) | Fixed: digests, with Renovate | #264 |

### Accepted, and what stays by design

Each of these was decided in writing, with the reason. None is hidden.

| What | Why it stays |
|---|---|
| The audit retention is unlimited by default | An upgrade must not delete data. Tugra logs a hint at startup and the docs say to set `TUGRA_AUDIT_RETENTION_DAYS` for an instance on the internet ([Retention](audit.md#retention)). The growth by anonymous callers is capped (about 21,000 events a day for one realm). |
| An attacker with many addresses gets 50 guesses in 15 minutes for each account | The price of not letting a few addresses lock a person out ([Account lockout by address](#account-lockout-by-address)). It is 4,800 guesses a day, which is nothing against a password of the required length, and a real user who signs in from a new address during an attack can see a `429` for up to 15 minutes. |
| An administrator of a tenant sees why an SMTP test failed | An administrator without access to the server log must be able to fix the host, the TLS setup or the login. The test works as a very slow probe of ports, rate limited, and the property is documented in [the management API](management-api.md). |
| Tugra does not send `Strict-Transport-Security` | Only the proxy knows that a name is served over https for good. The installation guide says what to set ([Exposure](installation.md#exposure)). |
| The built-in sign-in pages send no `Cross-Origin-Opener-Policy`, and the pages have no `form-action` | A policy other than `unsafe-none` cuts `window.opener` of an application that opens the sign-in in a popup, and `form-action` breaks the redirect after a form. Both are reviewed warnings in `.zap/rules.tsv`. |
| The MFA challenge token is a bearer token, and the TOTP lock shows only on the code request | Documented in [tokens.md](tokens.md#second-factor); the challenge is bound, single use and short. |
| OpenSSF Scorecard alerts "Code-Review", "Maintained" and "CII-Best-Practices" | They measure the number of people who review changes, the age and activity of the repository and a badge, not the code, and a change of code cannot fix them. They stay open on purpose and are not dismissed. |
| The informational findings of the ZAP and Schemathesis runs | Each rule in `.zap/rules.tsv` has a reason and a date. Stateful coverage of the write paths of the API is still to be improved ([#262](https://github.com/tugrahq/tugra/issues/262)). |

### What was not reviewed, and what changed since

- An outside reviewer or firm did not look at Tugra. The owner may arrange one, and the reports are welcome: see [SECURITY.md](../SECURITY.md).
- Releases 0.13.1, 0.13.2 and 0.14.0 came after round two: the repairs of the nightly run, the migration lock behind PgBouncer in transaction mode (the table `goose_lock`) and the redesign of the panel and the built-in pages. No separate reviewer looked at them. CI (tests with a real PostgreSQL, CodeQL, fuzzing, the nightly scans and the browser tests) covers them like any change.
- A review is a point in time. A change after it is covered by the checks of CI and by the next review, and the condition for the next major version is a new one.

## Redis

**Decision: no Redis** (2026-12-27, [#338](https://github.com/tugrahq/tugra/issues/338)). PostgreSQL stays the only thing to operate. The numbers are in [sizing.md](sizing.md#throughput-and-latency), measured with `scripts/bench`.

**Where Redis would help.** Three kinds of rows are short-lived and written often: the rate limit counters, sessions with their refresh tokens, and one-time tokens with authorization codes and sign-in requests. Only the counters matter: 68 to 96% of the time in PostgreSQL on the token endpoint and sign-in under load. Sessions are 3 to 33% and codes at most 16%, and both must survive a restart, so Redis would not be a safe home for them without persistence and the same disk writes.

**What it would cost.** A second required service to install, secure, back up, upgrade and monitor, in the chart, Compose and the docs, and a client library. New failure modes: with Redis down, sign-in either stops (limits fail closed) or loses its protection against guessing (fail open); a failover or a restart without persistence forgets lockouts; the counters and the audit log would no longer agree.

**What PostgreSQL alone carries** (one Tugra and one PostgreSQL of 2 cores each, one client, one address, measured before the change of #398; [sizing.md](sizing.md#throughput-and-latency) has the current numbers):

| Call | Per second |
|---|---:|
| Password sign-in | 63 (argon2id in Tugra is the limit) |
| Client credentials | 761 |
| Code exchange with authorization | 290 |
| Refresh | 671 |
| UserInfo | 4266 |

A user refreshes at most every few minutes: 10,000 signed-in users who refresh every 10 minutes are 17 refreshes a second, a fortieth of the measured number.

**What did show up** is that the counters of one client serialize its token requests (about 700 to 800 a second, whatever the number of replicas or cores) and refused a client with more than 30 requests running at once. That was how the counters were written, not where they are kept: a right secret needs no write at all, and since [#398](https://github.com/tugrahq/tugra/issues/398) it makes none (see [Counting only failures](#counting-only-failures-at-the-token-endpoint)).

**When the decision changes.** Measure again, and reconsider, when all of this holds: a real installation needs more than about 500 writes a second on the same rate limit rows or PostgreSQL's CPU is mostly the counters at more than about 2 cores, and a larger PostgreSQL does not solve it. A wish for a cache of reads is not enough: UserInfo and the public keys are far from a limit.

## Counting only failures at the token endpoint

Decided 2026-12-27 ([#398](https://github.com/tugrahq/tugra/issues/398)). It covers the authentication of confidential clients (token and revocation endpoints, login challenges, direct API) and the code exchange. Passwords, TOTP, emailed and texted codes and every other limit still count before the check, as before.

**Problem.** The counters counted every attempt before the check and gave a right one back afterwards. Requests that were still running used up the limit, so more than 30 at once from one address locked a client with the right secret out for 5 minutes, and two writes to the same two rows serialized the token endpoint.

**Decision.** Before the check, the two counters are read without a lock on the rows: a locked one is `429`. A right secret or code writes nothing (it deletes the count of the client if there is one, never a running lock). A wrong one is counted, and the failure that reaches the limit locks. Server errors are not counted.

**The limit under concurrency.** Reading first and counting later would let every request in flight be checked. So one process runs at most as many checks of a counter as it has failures left, and the others wait. None is refused for running at the same time. In one process exactly 30 wrong secrets from one address are checked in a window; with N replicas at most N times 30, and the answers stay at 30, because a failure that finds the lock is answered `429`. A right value that was checked on another replica while the lock started is still accepted. This matters little: client secrets are at least 32 characters and codes are random, single use and short lived, so these limits bound load. For passwords and short codes the same trade is not made.

**Not chosen.** `synchronous_commit = off` for the counters: faster, but the false `429` stays, and a crash forgets counts. Counting in memory: replicas would not share the lock. A count of running requests in the database: two writes for each request again.

## OpenID Connect library

Tugra builds on [`zitadel/oidc`](https://github.com/zitadel/oidc) v3, used as a dependency and not forked. It signs with `go-jose`, leaves storage to the application, and lets the application replace the token endpoint handlers.

### Alternatives

| Candidate | Why not |
|---|---|
| `authelia/oauth2-provider` | meets RFC 9068 out of the box, but brings its own JOSE fork without published advisories, has one main developer, and gives each concurrent refresh a different valid token |
| `luikyv/go-oidc` | one developer, young; reads stored clients only through its dynamic registration interface |
| `ory/fosite` | no release since December 2024; not tried |
| Our own implementation | request parsing, redirect checks, client authentication, PKCE, ID token and logout would all be ours to get right, with no outside users to report flaws |

### What Tugra does itself

`zitadel/oidc` writes `typ: JWT` on access tokens. Tugra replaces the `client_credentials`, authorization code and refresh token handlers and signs access tokens itself with `typ: at+jwt`. Storage, browser sessions, the sign-in page, keys and tenants are also Tugra's.

The library sits behind one package, and the token and session tables are Tugra's own, so it can be replaced later.

### Security requirements

The library does not guarantee these. Each one needs a test that runs in CI, added with the feature it protects:

- An authorization code is consumed atomically and works once, also across replicas.
- A `code_challenge` sent at authorization makes `code_verifier` mandatory for every client. In v3.55.1 the default handler appears to skip the check for confidential clients that omit the verifier (read in the code, not tested).
- Concurrent use of one refresh token returns the same new token; use after the grace period ends the session.
- Refresh tokens are stored hashed. The successor kept for the grace period is encrypted.
- Only the client a token belongs to can revoke it.
- Sign-out ends the session named by `sid`, which Tugra adds to the ID token.
- Access tokens carry `typ: at+jwt`. The ID token audience is the client only.
- Token responses carry `Cache-Control: no-store`.
- Nothing issued by one tenant is accepted by another.

The tests that hold them:

| Requirement | Tests |
|---|---|
| Code works once, also across replicas | `TestCodeGrantConcurrentUse`, `TestCodeReuseEndsTheSession`, `TestTwoReplicas` |
| `code_challenge` makes the verifier mandatory | `TestCodeGrantPKCE` |
| Concurrent refresh, use after the grace period | `TestRepeatInGraceReturnsTheSameSuccessor`, `TestReuseAfterGraceEndsTheSession`, `TestTwoReplicas` |
| Refresh tokens hashed, successor encrypted | `TestRefreshTokensAreStoredHashed` |
| Only the owner revokes a token | `TestRevokeGivesAnotherClientNothing` |
| Sign-out ends the session named by `sid` | `TestSignOutEndsTheSessionNamedBySid`, `TestTwoReplicas` |
| Access token `typ`, ID token audience | `TestMachineToken`, `TestIDTokenAudienceIsTheClientOnly` |
| `Cache-Control: no-store` | `TestTokenResponsesAreNotStored` |
| Tenant isolation | `TestNothingCrossesTenants` |

In addition: CodeQL runs on every pull request, on `main` and every week. Fuzz tests cover the parsers of untrusted input (the configuration file and its references, the JSON bodies of the sign-in and management APIs, password input, token verification in the example backend, and the parameters of the authorization, sign-in and sign-out endpoints), and run for 20 seconds each on every pull request. The security review before `v1.0` is in [Security review before v1.0](#security-review-before-v10).

### Conformance results

`scripts/conformance/run.sh` runs the OpenID Foundation conformance suite (release-v5.3.5) against Tugra built from the checkout, every night in CI: the plans Config OP, Basic OP, RP-Initiated Logout OP and Back-Channel Logout OP, and it saves the log package of each plan. Run of 2026-12-25:

| Plan | Result |
|---|---|
| Config OP | passed |
| Basic OP, 35 tests | 22 passed, 6 warnings, 4 to review, 3 skipped, none failed |
| RP-Initiated Logout OP, 11 tests | 3 passed, 8 to review, none failed |
| Back-Channel Logout OP, 2 tests | passed |

This is not a certification, and nothing was sent to the certification service. [certification.md](certification.md) says which profiles Tugra can claim, what is open, and the steps of the owner. What did not pass, all of it listed in `scripts/conformance/expected.json`:

| Test | Result | Reason |
|---|---|---|
| `oidcc-ensure-request-with-acr-values-succeeds` | warning | `acr_values` is ignored, so the ID token has no `acr` claim |
| `oidcc-claims-essential` | warning | `claims` is ignored, so `name` is not returned without the `profile` scope |
| `oidcc-scope-profile` | warning | no profile claims beyond `name` and `preferred_username` |
| `oidcc-scope-email`, `oidcc-alternate-happy-flow` | warning | the ID token holds the email claims too, on purpose: applications read them there |
| `oidcc-scope-address`, `-all` | skipped | the scope `address` is not supported |
| `oidcc-scope-phone` | warning | the scope `phone` is supported, but the user of the suite has no verified phone number, so the claims are left out |
| `oidcc-unsigned-request-object-supported-correctly-or-rejected-as-unsupported` | skipped | request objects are refused, which is allowed |
| `oidcc-prompt-login`, `oidcc-max-age-1` | review | a person looks at the screenshot of the second sign-in page |
| `oidcc-ensure-registered-redirect-uri`, `oidcc-ensure-request-object-with-redirect-uri` | review | a person looks at the screenshot of the error page |
| `oidcc-rp-initiated-logout-bad-post-logout-redirect-uri`, `-query-added-to-post-logout-redirect-uri` | review | a person looks at the screenshot of the error page |
| `oidcc-rp-initiated-logout-no-params`, `-only-state`, `-no-post-logout-redirect-uri` | review | a person looks at the screenshot of the sign-out page |
| `oidcc-rp-initiated-logout-modified-id-token-hint`, `-bad-id-token-hint`, `-no-id-token-hint` | review | the tests ask for an error page, and Tugra shows its sign-out confirmation page (a hint that is missing or not valid asks the user first): the reviewer may not accept it, see [certification.md](certification.md#what-is-missing) |

The first run failed one more test, `oidcc-refresh-token`: it sends `prompt=consent` to ask for `offline_access`, and repeats the scope in the refresh request. Tugra refused both and now accepts both. `acr_values` and `claims` were refused too, and two tests failed; they are ignored now. The first run of the logout plans found that a sign-out with only a `state` (no application) was refused as expired, because the token of the confirmation form was bound to a state that the form did not carry; it is fixed. `prompt`, `max_age` and single sign-on are covered by the suite; that UserInfo refuses the token of an ended session by `TestUserInfoStopsWhenTheSignInEnds` and `TestTwoReplicas`.

## Sign in with Google and Apple

Status: built, as additions to 1.x (see [Compatibility with 1.x](#compatibility-with-1x-of-social-sign-in)). The guide for operators is [social-login.md](social-login.md). Where the build differs from the design below, [What differs from the design](#what-differs-from-the-design) says so. The real accounts at Google and Apple have not been tried: see [What the owner does by hand](#what-the-owner-does-by-hand).

Tugra becomes the OpenID Connect relying party of Google and of Apple, for each tenant. An application that uses Tugra for sign-in, also one with its **own** sign-in screen, offers "Sign in with Google" by sending the browser to the authorization endpoint with `idp_hint=google`. The application still receives a normal authorization code from Tugra and never talks to Google or Apple.

### Decisions of the owner (fixed)

- An email address is unique per user in a tenant (already true: `UNIQUE (tenant_id, email)`).
- A social sign-in is **linked automatically** to the existing user with the same email address. There is no "sign in with your password first" step. Two exceptions, added later (issue 428): a user who holds a `tugra:` permission, and a Google address that is neither `@gmail.com` nor of a Workspace account (`hd`), see [Linking exceptions](#linking-exceptions).
- The first sign-in of a person may be a social one. Tugra then creates the user (if the provider allows sign-up, see [Sign-up](#sign-up-and-the-default-of-allow_sign_up)).
- The "hide my email" address of Apple is a different address. It matches nobody, so it makes a separate account. This is accepted and is documented, nothing is done about it.
- Applications start the flow from `/authorize`, with their own screen. Buttons on the built-in page come in addition.

### Linking exceptions

Two rules apply to the link by address of every sign-in, in `directory.mayLinkByEmail`:

- A user who holds a `tugra:` permission through a role is never linked by address, by any provider (`account_privileged`). An address proves too little for an account that administers others.
- Google links only where it is the authority for the address: `@gmail.com`, or a Workspace account (`hd` claim), as [Google advises](https://developers.google.com/identity/gsi/web/guides/verify-google-id-token). Otherwise the answer is `account_exists`. Sign-up and known identities are not affected.

### Decisions added by this design

| Topic | Decision | Reason |
|---|---|---|
| When to link | Only if the provider says the email address is verified. | An unverified address says nothing about who holds it. Linking on it is account takeover. |
| Account with an unverified address | Linking clears its password hash, ends all its sessions, removes its second factors, enrolment codes, passkeys, personal access tokens and linked identities, and marks the address verified. | Closes the pre-registration takeover, see [Pre-registration takeover](#pre-registration-takeover). |
| Several identities | A user may have any number of linked identities, at most one per provider and subject. | A person may use Google and Apple. |
| Unlinking | Not allowed for the last way to sign in (a password, or another identity). Management API and panel; the user on the account page too, see [Self-service link and unlink](#self-service-link-and-unlink). | A user must not lock themselves out. |
| Second factor | The tenant policy and the factors of the user still apply after a social sign-in. Tugra does not trust the second factor of Google or Apple. | Tugra cannot see how Google or Apple signed the person in. The policy is a promise of the tenant to its applications. |
| `amr` | `["fed"]`, and `["fed", "otp", "mfa"]` after a code. A new claim `idp` holds `google` or `apple`. | RFC 8176 has no value for a federated sign-in. `fed` is an extension that is documented here, and `idp` names the source. `pwd` would be false. |
| `allow_sign_up` | Per provider and tenant, default `false`. | Tugra has no self-registration today. Creating a user for any person with a Google account is a decision of the tenant, not a default. |
| Endpoints | The URLs of Google and Apple are constants in the code. No setting, API field or file key can name a URL. | No server-side request forgery through the configuration. |
| State | Kept in the database, on the server. Not in a cookie. | Apple sends the callback as a cross-site POST (`response_mode=form_post`), and a cookie of `SameSite=Lax` or `Strict` does not come with it. |
| Secrets | The Google client secret and the Apple private key are encrypted with the existing encryption key, like the SMTP password. | One mechanism, one rotation. |
| Apple client secret | A short-lived ES256 JWT made on demand from team id, key id and the `.p8` key, never stored. | Apple allows up to 6 months. Making it per use removes the need to rotate or store it. |

### Data model

One migration, expand only (the number is the next free one at the time of the merge; the previous release must be able to run on the new schema).

```sql
-- Which providers a tenant offers, and the credentials of its application at the provider.
CREATE TABLE identity_providers (
    tenant_id      text    NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    provider       text    NOT NULL CHECK (provider IN ('google', 'apple')),
    enabled        boolean NOT NULL DEFAULT false,
    client_id      text    NOT NULL,                 -- Google client id; Apple Services ID
    client_secret  bytea   NOT NULL DEFAULT ''::bytea, -- Google only, encrypted (Box.Seal, use "idp_secret/<tenant>/<provider>")
    apple_team_id  text    NOT NULL DEFAULT '',
    apple_key_id   text    NOT NULL DEFAULT '',
    apple_key      bytea   NOT NULL DEFAULT ''::bytea, -- Apple only, the .p8 PEM, encrypted
    allow_sign_up  boolean NOT NULL DEFAULT false,
    config_locked  boolean NOT NULL DEFAULT false,   -- defined by the configuration file
    created_at     timestamptz NOT NULL DEFAULT now(),
    updated_at     timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, provider),
    CHECK (provider <> 'apple' OR (apple_team_id <> '' AND apple_key_id <> ''))
);

-- A person's account at a provider, linked to a user.
CREATE TABLE user_identities (
    tenant_id      text NOT NULL,
    id             uuid NOT NULL DEFAULT gen_random_uuid(),
    user_id        uuid NOT NULL,
    provider       text NOT NULL CHECK (provider IN ('google', 'apple')),
    subject        text NOT NULL CHECK (subject <> '' AND octet_length(subject) <= 255), -- the "sub" of the provider
    email          text,                 -- the address the provider gave at the last sign-in, normalized; informational
    created_at     timestamptz NOT NULL DEFAULT now(),
    last_sign_in_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, id),
    UNIQUE (tenant_id, provider, subject),
    FOREIGN KEY (tenant_id, user_id) REFERENCES users (tenant_id, id) ON DELETE CASCADE
);
CREATE INDEX user_identities_user ON user_identities (tenant_id, user_id);

-- Which provider signed a session in, so that a refresh repeats the claim idp.
ALTER TABLE sessions     ADD COLUMN idp text;
ALTER TABLE sso_sessions ADD COLUMN idp text;
```

- Every query names `tenant_id`. The re-encryption queries across tenants go in the `unscoped` allowlist.
- The config ownership table (`config_objects`) gets the kind `idp` (an existing text column, so no change of schema) with the id `<provider>`.
- No token of the provider is stored: Tugra never calls an API of Google or Apple after the sign-in.
- Users created by a social sign-in have `state = active`, `password_hash IS NULL`, `email_verified = true`, no username, no roles. The previous release already treats an active user without a password hash as one who cannot sign in with a password (`internal/directory/sessions.go`), so a rollback is safe.
- The re-encryption of stored values (the `secretStore` list in `cmd/tugra`, which the key check at start and the pending-values metric use too) gets `identity_providers.client_secret` and `apple_key`, with the count and "under an unknown key" figures that exist for the SMTP password. A user that is deleted loses its identity rows, so that no address of the provider stays.
- The state and the ticket of a flow are one-time tokens (`internal/onetime`, purposes `social_state` and `social_ticket`), so there is no new table and the existing purge applies.

### Fixed provider endpoints

The code holds, as constants, for each provider: issuer, authorization endpoint, token endpoint, JWKS URI.

| | Google | Apple |
|---|---|---|
| Issuer | `https://accounts.google.com` (the form `accounts.google.com` without scheme is accepted too) | `https://appleid.apple.com` |
| Authorization | `https://accounts.google.com/o/oauth2/v2/auth` | `https://appleid.apple.com/auth/authorize` |
| Token | `https://oauth2.googleapis.com/token` | `https://appleid.apple.com/auth/token` |
| JWKS | `https://www.googleapis.com/oauth2/v3/certs` | `https://appleid.apple.com/auth/keys` |
| Scopes | `openid email profile` | `name email` (response mode `form_post`, required by Apple with these scopes) |
| ID token algorithm | RS256 | RS256 |

Discovery documents are not fetched at run time: a fetched document would be input to trust. A change of these URLs is a code change and a release. The provider layer takes its endpoints from a struct, and only tests and a test-only build tag (`fakeidp`, see [Tests](#tests-with-a-fake-provider)) can set another one.

### The flow, step by step

Paths are below the issuer of the tenant (`<public url>/t/<tenant>`).

Starting:

1. The application sends the browser to `<issuer>/authorize?...&idp_hint=google`. The built-in sign-in page offers the same through a button, a link to the start endpoint below with its own request id.
2. The authorization endpoint validates the request as it does today (client, exact redirect URI, PKCE, scopes). With a usable single sign-on session and no `prompt=login`, it issues the code at once, the hint is not needed. With `prompt=none` it answers `login_required`. Otherwise, with `idp_hint`:
   - a hint that is repeated is refused as any repeated parameter is;
   - a hint that names a provider that is unknown, disabled or not fully configured for the tenant is answered with the error `invalid_request` to the redirect URI (description "idp_hint names a provider that is not available");
   - otherwise the endpoint stores the request in the login request store (the one the built-in page uses, with its limit per address and per tenant) and redirects to `<issuer>/login/social/<provider>?request=<id>&origin=app`. The hint wins over the `login_url` of the client: an application that has its own login page still reaches the provider.
3. `GET <issuer>/login/social/<provider>?request=<id>` (start): limited per address; reads the login request (without using it up); checks that the provider is enabled. It makes
   - the **state**: a one-time token of 256 bits (only its hash is stored), purpose `social_state`, valid 10 minutes, whose data holds the provider, the login request id (hash), the origin (`app` or `page`), the nonce, the PKCE verifier (encrypted with the encryption key) and the hash of the binding cookie;
   - a **nonce** of 128 random bits and a **PKCE** `code_verifier` (S256);
   - a **binding cookie**: 32 random bytes, `HttpOnly`, `SameSite=Lax`, `Secure` as the single sign-on cookie is, named like it with a prefix of its own, path of the issuer, 10 minutes.
   It answers `303` to the authorization endpoint of the provider with `response_type=code`, `client_id`, `redirect_uri`, `scope`, `state`, `nonce`, `code_challenge`, `code_challenge_method=S256`, and for Apple `response_mode=form_post`. For Google it adds `prompt=select_account`, so that a person with several accounts chooses.
4. The person signs in at Google or Apple.

The callback, which is `<issuer>/login/social/google/callback` (GET) and `<issuer>/login/social/apple/callback` (POST, `application/x-www-form-urlencoded`, at most 16 KB). This exact URI is the redirect URI that the owner registers at the provider. It is built from `TUGRA_PUBLIC_URL`, never from the request, and shown by the management API (`redirect_uri`) and the panel.

5. Callback, in this order. Any failure at a step stops there:
   1. The method must be the one of the provider. The request is counted against the limit of the address.
   2. `state` is required; it is **consumed atomically** (one use, across replicas) for the tenant of the path. An unknown, expired, used or foreign state gives the error page "Cannot sign in" (400) and no redirect, because nothing is trusted yet. Only now is the state known, so the provider of the state has to equal the provider of the path.
   3. If the provider sent `error` (for example `access_denied` when the person cancelled), the flow ends with the error `access_denied`, or `temporarily_unavailable` for `temporarily_unavailable` and `server_error`. The text of the provider is never shown or logged.
   4. `code` is required. Tugra sends the token request to the fixed token endpoint: `grant_type=authorization_code`, `code`, `redirect_uri`, `code_verifier`, and the client credentials (Google: `client_id` and `client_secret` in the body; Apple: `client_id` and `client_secret` = the JWT below).
   5. The **ID token** from the token response is validated: signature with a key of the JWKS of the provider (matching `kid`, algorithm RS256 only, `none` and HMAC never), `iss` equal to the issuer, `aud` equal to the `client_id` of the tenant (an array must contain it, and with more than one value `azp` must equal it), `exp`, `iat` and `nbf` with 60 seconds of skew, `nonce` equal to the stored nonce (constant time), `sub` present, at most 255 bytes, printable. The access token of the provider is dropped unused.
   6. Claims are read: `email` (normalized with the same function as the rest of Tugra), `email_verified`, `sub`. `email_verified` is true if it is the boolean `true` or the string `"true"` (Apple sends a string in some cases and a boolean in others), and false otherwise, also when it is missing. For Apple, `is_private_email` is read the same way and only noted in the audit event. The name comes from the claim `name` of Google. Apple sends the name only the first time and **in the POST form field `user` (JSON), which is not signed**: it is used only as the display name of a user that Tugra is creating, trimmed, at most 200 characters, control characters removed, and **never** for the email address or for linking.
   7. The identity is resolved in one database transaction, see [Linking rules](#linking-rules). Its outcome is `signed_in`, `linked` or `created`, or a refusal with a reason.
   8. A new **ticket** is issued (one-time token, purpose `social_ticket`, subject the user, 2 minutes), carrying the provider, the identity, the origin, the login request id and the hash of the binding cookie from the state. The state is already used up.
   9. The answer is `303` to `<issuer>/login/social/continue?ticket=<t>` with `Cache-Control: no-store`, `Referrer-Policy: no-referrer`. The callback sets no cookie and does not sign anybody in.
6. `GET <issuer>/login/social/continue?ticket=<t>`: this is a top-level navigation by a redirect, so the `Lax` binding cookie comes with it, also after Apple's cross-site POST. (A `Lax` cookie also travels with a cross-site top-level GET, so the defence is not the site of the request: it is the random name of the cookie for each flow and the hash check below.) It
   1. checks that the cookie is present and its hash equals the hash in the ticket (constant time). Without it the ticket is **not** used up and the answer is the error page. **This is the defence against login CSRF**: an attacker who starts a flow in their own browser and makes the victim's browser load the callback gets a ticket that the victim's browser cannot use;
   2. consumes the ticket, checks that the user is still active, and asks the second step as the built-in page does (`login.SecondFactor.Needs`):
      - nothing needed: establishes the single sign-on session with `amr = ["fed"]` and `idp`, replaces the session that the browser had, takes the stored login request and calls the authorization endpoint's continuation, which issues the code and redirects to the application;
      - a factor to type, or to enrol under `required`: `SecondFactor.Begin` with the source `social` (a new source next to `password` and `login_url`). After the right code the session starts with `amr = ["fed", "otp", "mfa"]`. The enrolment under `required` counts the verified email address from the provider as the proof that the enrolment code gives (like accepting an invitation does), so the person is not asked for a code that was mailed to the address they just proved.
   3. clears the binding cookie.

Errors after the state is valid go to the place the person came from, with fixed texts and no personal data:

| Origin | What happens |
|---|---|
| `page` (button on the built-in page) | The sign-in page of the same request is shown again with a generic alert ("Sign-in with Google did not work. Try again or use another way."). The request is not used up. |
| `app` (`idp_hint`) | The browser is redirected to the redirect URI of the application with `error` and `state` of the authorization request: `access_denied` (cancelled, no verified email, sign-up not allowed, user not usable, ticket or binding failed), `temporarily_unavailable` (provider unreachable or slow, rate limited) or `server_error`. The description is a fixed sentence. |

### Linking rules

One function of `internal/directory` does all of it in one transaction, with the user row locked (`SELECT ... FOR UPDATE`), and is the only place that links or creates:

1. **Known identity** (`tenant, provider, subject` exists): that user signs in, by `sub` only. A changed email at the provider matches nobody else. If the user is not `active` (suspended, deleted) the sign-in is refused (`user_not_usable`) with the same page as every refusal.
2. **New identity.** If the provider gave no email, or `email_verified` is not true: refused (`email_not_verified`). Nothing is linked or created.
3. **A user with that email exists:**
   - `suspended`: refused. A deleted user has no email, so it never matches.
   - `invited` (an invitation is open): the verified address proves what the invitation link proves. The user becomes `active`, open invitation tokens are consumed, the roles the administrator gave stay.
   - `active` with a **verified** email: the identity is linked. Nothing else changes.
   - `active` with an **unverified** email: see [Pre-registration takeover](#pre-registration-takeover). The identity is linked and the account is cleaned.
4. **Nobody has the email.** If the provider has `allow_sign_up = false`: refused (`sign_up_disabled`). Otherwise a user is created: `active`, the verified email, the display name if there is one, no password, no roles, no username. If two first sign-ins race, the unique keys make one lose, and the loser repeats the resolution once and finds the first one's rows.

The outcome and what happened go into the audit event, so an administrator can see why an account was linked.

### Pre-registration takeover

The attack: an attacker creates an account with the victim's email address and a password they know (any application that creates users with an unverified address allows it), then waits. When the victim signs in with Google and the address matches, an auto-link without a clean-up would give the attacker's password and sessions a way into the victim's account.

The rule: when an identity is linked to an account whose `email_verified` is false, in the same transaction Tugra
- sets `password_hash` to `NULL`,
- ends all sessions of the user and their single sign-on sessions (refresh tokens stop working),
- removes the second factors and enrolment codes of the user (the attacker may have enrolled one under the `optional` policy), and the passkeys,
- removes the personal access tokens and the identities that were linked before (an attacker can make both on an account that is not verified); one function does this for social sign-in, the generic providers (OpenID Connect, LDAP, SAML, Microsoft, GitHub) and SCIM,
- deletes the unused one-time tokens of the user (reset, verification, invitation),
- marks the email address verified.

The person can set a password later with the password reset, which a verified address allows. The audit event `identity.link` records `email_verified_before: false`, `password_cleared`, and `sessions_ended`, and the user gets the security notice for ended sessions that exists today when the tenant has it on. A linking to an account with a verified address does none of this: whoever verified that address held it.

#### SCIM follows the same rule

The tenant setting `scim_email_verified` (`off` by default) lets an administrator say that the identity source is authoritative for addresses. With `on`, an address that SCIM creates or changes is marked verified. This is a second way to verify an address that nobody proved to Tugra, so the takeover rule applies to it, and it is not weaker than the social one:

- SCIM never adopts an account by creating: a `POST` with an address that a user holds is `409 uniqueness`. A source that wants to manage an account that exists finds it with the filter and writes it by id.
- When a write marks an address verified that was **not** verified before, and the user is `active` or `suspended` (so they may hold a password or sessions), the same transaction does what the link of an identity does: the password is removed, all sessions and refresh tokens end, the second factors, enrolment codes, passkeys, unused one-time tokens and queued mails with a link go. It also removes the personal access tokens and the linked identities of the user, which a person can set up on an unverified account too. An `active` user then becomes `invited` and gets an invitation, because nothing is left to sign in with. A suspended user who is made active again goes through the same, and is invited.
- An `invited` user holds nothing (no password, no session), so the address is only marked verified and the invitation stays valid. A user whose address was already verified, and who gets another one from the source, keeps everything: the source says that the new address is theirs.
- The audit event `user.update` has `email_verified_by_source`, `email_verified_before` and `account_cleaned`.
- The setting is not retroactive. An address becomes verified at the next write of that user through SCIM, which an identity source does for every user on a full sync. An administrator who does not want the clean-up for an account that is in use verifies its address first with the management API.

#### The email verification link follows the same rule

Who can hold an unverified address **and** a password? Every way that an account comes to exist:

| Path | Password | Unverified address | Who vouches |
|---|---|---|---|
| Management API `POST /users` with `password` | yes, from the caller | yes, always | The caller: an administrator, or an application that runs its own sign-up form. Tugra cannot tell the two apart. |
| Invitation | none until the person accepts; accepting verifies the address | no | The link of the invitation. |
| SCIM | never (an invited user is made) | only with `scim_email_verified` | The source; clean-up above. |
| Social, generic providers, LDAP, SAML | none, or removed by the link | verified by the provider, or cleaned | See the rules above. |
| Declarative configuration / import | none | n/a | Users are not imported with passwords. |
| Administrator sets a password (`SetPassword`) | yes | unchanged | The administrator. |

Tugra has no self sign-up of its own. The only way to a password on an unverified address is the management API, and an application that offers a sign-up form uses it. So "self sign-up" and "administrator creates a user with a password" look the same to Tugra. In both the verification link is sent to the address, and the person who clicks it is the person who reads that mailbox. That proves the mailbox. It does not prove that the person who set the password is the same person: in the pre-hijack case an attacker typed the victim's address and chose the password.

Time cannot tell the cases apart. A victim who asks for a mail after the attacker created the account looks like an honest sign-up whose mail was requested after the password was set. So the decision is that the **link is not enough to keep a password**; the person must also show the password:

- The page of the link, for an `active` user whose address is not verified and who has a password, asks for the password next to the button, and has a second button for a person who did not choose a password.
- The right password keeps the account as it is (the password, passkeys, and so on) and verifies the address. The person who signs up and verifies their own address loses nothing. An administrator who made the account gives the password to the user, who uses it here.
- The second button, or a user who does not know the password, runs the same clean-up as the social link (`cleanUnverified`: password, sessions, second factors, passkeys, personal access tokens, linked identities, one-time tokens and mails with a link are removed) and verifies the address. The person then sets a password with the password reset.
- A wrong password verifies nothing and does not use the link up, so a typo costs nothing. Tries are counted per user (`verify_password`, 10 in 15 minutes) so the link cannot be used to guess a password.
- A user who has no password (an invited user, or one that signs in with a provider) and an address that is already verified: nothing changes.
- The audit event `user.email_verify` gets `account_cleaned` (`true` when the clean-up ran). Neither the password nor its hash is recorded.
- No migration: the rule needs the user row and the password only.

What this does not cover: a provider account that was **not** verified to its real owner (the provider's own flaw) and an address that changed hands at the provider (a person who later gets the same address at the provider gets a different `sub`, and links by email only if the first account was never linked). The second case is the reason that a known `sub` always wins over the address. It is listed in the risks.

### Sign-up and the default of `allow_sign_up`

Today a user can only be created by an administrator or an application with the management API, or by an invitation. Letting a social sign-in create users is the first self-registration of Tugra. It is a per-provider switch of the tenant, **default `false`**: with it off, only a person who already has an account with a matching verified email address (or an open invitation) can sign in with the provider. A tenant whose application wants "first sign-in with Google creates the account" sets `allow_sign_up: true` for that provider. The default is `false` because a tenant that has never allowed self-registration must not start allowing it by adding a provider, and because a created user has no roles, so the application decides what such a user may do.

### Apple client secret

`client_secret` for Apple is a JWT, built when needed and kept in memory for up to 30 minutes:

- header: `alg: ES256`, `kid`: the key id of the tenant's key;
- claims: `iss`: team id, `iat`: now, `exp`: now + 30 minutes (Apple's limit is 6 months, and a short life costs nothing when it is made on demand), `aud`: `https://appleid.apple.com`, `sub`: the Services ID (`client_id`);
- signed with the `.p8` private key (PKCS#8 PEM, EC P-256). The key is checked when it is saved (parses, is EC P-256) and the error says only that the key is not valid. It is not shown again; the API only says `private_key_set`.

### Provider HTTP and the JWKS

- One shared `http.Client` for the provider calls: total timeout 10 seconds, connect and TLS handshake 5 seconds, TLS 1.2 or higher, redirects **not** followed (a redirect is an error), the response body read up to 1 MB for the token endpoint and 256 KB for the JWKS, `Content-Type` must be JSON. The proxy settings of the environment are honored, so that an operator can send the traffic through an egress proxy. The client refuses a request whose host is not one of the four fixed hosts (belt and braces: the URLs are constants).
- The JWKS of a provider is cached in memory per provider (the keys are the provider's, not the tenant's). The cache time follows `Cache-Control: max-age`, bounded to 5 minutes at least and 24 hours at most. A token with an unknown `kid` forces one refetch, at most once a minute for all callers (single flight), which is how a **rotation** is followed. If a refetch fails, the cached keys stay usable for what they cover for up to 24 hours (the signature was checked against a key that the provider published), and a `kid` that is not in the cache fails the sign-in with `temporarily_unavailable`. At most 20 keys are kept. A key that is not RSA of 2048 bits or more is ignored.
- Metrics: `tugra_social_sign_ins_total{provider,result}` (result is `success` or one of the fixed reasons below) and `tugra_idp_request_duration_seconds{provider,endpoint}` (`token` or `jwks`), in the table of [installation.md](installation.md#metrics).
- An operator whose network blocks outbound traffic (a Kubernetes `networkPolicy`, a firewall) has to allow HTTPS to the four hosts. The installation guide says so and the chart documents it.

### How the application asks for it

The parameter is **`idp_hint`**, with the values `google` and `apple`.

- The name follows `login_hint` and `id_token_hint`, which OpenID Connect already defines for the same purpose (a hint that does not replace the checks), and it is the name that other identity services use for the same thing, so integrators find it.
- It is a hint: with a usable session it changes nothing, and Tugra is free to refuse it with `invalid_request`, never to guess another provider.
- It is an addition: Tugra ignored parameters that it does not know before. A client that sent `idp_hint` to an older Tugra got the normal sign-in page.
- The built-in sign-in page shows one button for each provider that is enabled for the tenant and fully configured. A tenant without providers sees the page as before.

An application with its own screen draws a "Sign in with Google" button that links to `<issuer>/authorize?client_id=...&redirect_uri=...&response_type=code&scope=openid&state=...&code_challenge=...&idp_hint=google`, and handles the code as for a password sign-in. The brand guidelines of Google and Apple for the button apply to the application's own button. The built-in page uses the official texts "Sign in with Google" and "Sign in with Apple" with inline marks.

### Tokens

For a social sign-in the access token and the ID token carry `amr` (`["fed"]`, or `["fed", "otp", "mfa"]` after the tenant's second factor) and a new claim `idp` (`"google"` or `"apple"`). Both are stored in the session rows, so a refresh repeats them. A password sign-in has no `idp`. UserInfo is unchanged. `fed` is not in the registry of RFC 8176, which has no value for a federated sign-in. It is documented in [tokens.md](tokens.md), and a backend that needs a second factor still checks for `mfa`. The audit event `user.sign_in` has the same two values.

### Management API, file and panel

All of it is an addition, with the permissions that exist.

| Surface | Addition |
|---|---|
| API | `GET /tenants/{tenant}/identity-providers` (list), `GET`, `PUT` and `DELETE /tenants/{tenant}/identity-providers/{provider}` (`google` or `apple`), with `tugra:settings:read` and `tugra:settings:write`. The body has `enabled`, `client_id`, `allow_sign_up`, for Google `client_secret` (write only), for Apple `team_id`, `key_id`, `private_key` (write only); the answer has `client_secret_set` or `private_key_set`, `locked` and the read-only `redirect_uri`. A secret that is left out stays if `client_id` (and for Apple team and key id) stay the same; a changed `client_id` needs a new secret. The system realm has no providers (it has no authorization endpoint): `404`. A provider that the file owns answers `409 managed_by_configuration` to a change. |
| API | `GET /tenants/{tenant}/users/{user}/identities` (`tugra:users:read`) and `DELETE /tenants/{tenant}/users/{user}/identities/{identity}` (`tugra:users:write`, guarded like the other user changes). The last way to sign in answers `409 last_sign_in_method`. Unlinking does not end sessions; the existing session endpoints do. There is no call to link: linking only happens at a sign-in. |
| File | `tenants[].identity_providers.google` and `.apple` with the keys above (`client_secret` and `private_key` take `${ENV}` references like the SMTP password and are never printed). Each block is owned as a whole and locked, like `smtp`: applying replaces it, and a block that leaves the file is released and stays. The ownership kind is `idp`. |
| Panel | In Settings, a screen "Sign-in providers" beside SMTP (redirect URI to copy, fields, enabled, sign-up), and on the user page a list "Linked accounts" with an unlink button. The panel's endpoints are not covered by the 1.x promise. |
| Audit | `idp.update` (create, replace and remove, `removed: true`; details: provider, enabled, allow_sign_up, `client_id` set; never a secret), `identity.link`, `identity.unlink`, and new `via` and `idp` details on `user.sign_in` and `user.create`. File changes use the existing `config.*` events with the target kind `idp`. |

### Security rules

- A sign-in never links or creates without a verified email address, and a known `sub` is always trusted over the address.
- The state is server side, 256 bits, one use, tenant bound. The nonce, the PKCE verifier and the browser binding each close a different attack (replay of an ID token, interception of the code, login CSRF).
- The callback trusts nothing before the state is consumed, and shows no detail of the provider or of the person in a page, a redirect, a log line or an audit event. Provider errors are mapped to fixed codes.
- Redirects to the application are built from the registered redirect URI of the stored request, registered value first, as everywhere else.
- Secrets are encrypted at rest, never returned, never logged, never in audit details, and checked on save.
- The audit event of a social sign-in has the user id, provider and outcome. It has no email address, no `sub` and no name, because the audit log of Tugra holds ids and states.
- Outbound requests go only to four fixed hosts, with timeouts and size caps, and never follow redirects.
- Pages stay without JavaScript, `Referrer-Policy: no-referrer` and `no-store` as the other sign-in pages.

### Rate limits

New purposes of the limiter, all counted before any database or provider work:

| Purpose | Limit | Why |
|---|---|---|
| `social_start` | per address 120 in 5 minutes (as the sign-in request), per tenant 20000 in 10 minutes | each start writes a state row for 10 minutes: bounded like the login requests |
| `social_callback` | per address 120 in 5 minutes | each callback costs a request to the provider and a signature check |
| `social_continue` | per address 120 in 5 minutes | the step before a session |

A refused request answers the error page (`429` with `Retry-After`) or, when the state is known, `temporarily_unavailable` to the application. There is no limit per account: nothing is guessed (the state is 256 bits).

### Audit events (names stable for 1.x)

| Action | When |
|---|---|
| `user.sign_in` | success with `via: social`, `idp`, `amr`; failure with `via: social`, `idp` and a `reason`. |
| `identity.link` | A new identity was linked (also at sign-up). Details: `idp`, `how` (`email` or `sign_up` or `invitation`), `email_verified_before`, `password_cleared`, `sessions_ended`, `private_email` (Apple relay). Actor: the user. |
| `identity.unlink` | Management API or panel. Details: `idp`. A refused unlink of the last way to sign in is a plain `409` and leaves no event. |
| `idp.update` | Management API: a provider was written or removed. |
| `user.create` | with `via: social` for a user created at sign-up. |

Reasons of a failed social sign-in (the same set is the label of the metric): `state_invalid`, `binding_failed`, `provider_denied`, `provider_unavailable`, `token_invalid`, `email_missing`, `email_not_verified`, `sign_up_disabled`, `domain_not_allowed`, `user_not_usable`, `sign_in_not_fresh`, `mfa_failed`, and in the metric only `rate_limited` (a refused request writes no audit event, so a flood cannot fill the log). Failures before the state is known are anonymous failures and fall under the cap of [Failures of anonymous callers](audit.md#failures-of-anonymous-callers).

### Failure modes

| What fails | What the person and the application get |
|---|---|
| Provider down, slow or a bad answer | After the state is valid: `temporarily_unavailable` (app) or the alert on the page. Nothing is created. |
| JWKS unreachable, key known | The sign-in works from the cache. |
| JWKS unreachable, key unknown | `temporarily_unavailable`. |
| Wrong client secret or key (configuration) | `server_error` to the application, an error line in the log with the provider and tenant, a `provider_unavailable`-class failure in the metric. The tenant's administrator sees it as failures of one provider. |
| State used, expired or from another tenant | The error page, no redirect. |
| Cookie missing at the continue step (another browser, blocked cookies) | The error page; the ticket expires. |
| Two replicas, one callback | One consumes the state. The other sees an unknown state. |
| User suspended between steps | Refused at the continue step. |
| Provider removed or disabled while a flow runs | The callback finds no usable provider: `access_denied`/alert. |
| Encryption key lost | As for SMTP: the secret cannot be read and the provider answers `server_error` until the secret is saved again. |

### Compatibility with 1.x of social sign-in

Everything above is listed in [versioning.md](versioning.md#what-is-covered) as an addition: new paths and fields of the management API, a new optional parameter, a new claim, a new `amr` value (`fed`; a client must already ignore values it does not know, and the documentation says so), new audit actions and details, new metrics, new optional keys of the file, and a migration that only adds tables and nullable columns. An existing client, token, file or script behaves as before. A tenant without providers sees no change. The rollback of one release works because the previous release ignores the tables and treats an active user without a password as unable to use a password.

### Out of scope of this version, and the plan

| Not now | Plan |
|---|---|
| **Native `id_token` exchange** | Done, see [Native ID token exchange](#native-id-token-exchange). |
| Self-service link and unlink on the account page | Done, see [Self-service link and unlink](#self-service-link-and-unlink). |
| Other providers (Microsoft, GitHub) and a generic OpenID Connect provider | A generic provider needs administrator-supplied URLs and therefore a real SSRF design (allowed schemes and ports, no private networks, DNS rebinding). That is a decision of its own. Providers with fixed hosts fit the same layer. |
| Roles or a default role for users created at sign-up | A `default_roles` list per provider. |
| Restricting by domain (`hd` of Google) | `allowed_domains` per provider. |
| Apple server-to-server notifications (consent revoked, account deleted) | Done, see [Apple server-to-server notifications](#apple-server-to-server-notifications). |

### Apple server-to-server notifications

Apple posts a signed token to an address that the owner enters at the primary App ID (`<public url>/t/<tenant>/login/social/apple/notifications`). It says that a person stopped using Sign in with Apple with the app (`consent-revoked`), deleted the Apple account (`account-delete`), or turned the private email relay off or on (`email-disabled`, `email-enabled`).

| Topic | Decision | Reason |
|---|---|---|
| Trust | Only the signature counts. The token is checked like an ID token (RS256 with a key of Apple, `iss`, `aud` = the Services ID or one of the additional client ids), without a nonce, and its `iat` must be at most 24 hours old and not in the future. The body is `{"payload": "<token>"}` as Apple sends it, or a form with `payload`, at most 16 KB. | A call from anybody else must change nothing. A day covers the retries of Apple. |
| Replay | The `jti` is stored in PostgreSQL (`onetime.Seen`, purpose `social_notification`, per tenant) for as long as the event could be accepted. The check comes before the work, so concurrent copies and other replicas do one. If the work fails, the entry is taken back (`onetime.Forget`) so that the retry of Apple is not taken for a replay. A replay is answered `200` and does nothing. | A replayed old event must not unlink an identity that the person linked again since. |
| Stale events | An identity that was linked more than 2 minutes after the `event_time` of the event is not touched. | The person consented again. An event that arrives late is not about that. |
| Answers | `200` for a well-formed signed event, also when the person or the event type is not known. `400` for everything else (not signed, wrong audience or age, bad body, a tenant without Apple), with no body. `429` over the limit (`social_notification`: 600 per 5 minutes per address, 3000 per tenant). `503` with `Retry-After` when the keys of Apple cannot be had, `500` when Tugra fails: Apple retries both. | Nobody learns who has an account. |
| `consent-revoked`, `account-delete` | The identity is removed. The sessions and refresh tokens that Apple signed in (`sessions.idp`, `sso_sessions.idp` = `apple`, and the sessions of clients that were opened in such a browser session) end. Sessions of a password sign-in stay. | What Apple vouched for is gone. |
| Last way to sign in | `RequireOtherSignInMethod` is not asked, because the way in is gone whatever Tugra does. If the identity was the last way to sign in (no password, no other identity), the user is **suspended, not deleted**, and all their sessions end. An administrator can restore access, or delete the user. | Deleting data on a message from outside is not reversible. Suspension is, and it keeps the audit trail attached to a user. |
| `email-disabled`, `email-enabled` | Audited only. The address that Tugra holds is not changed. | The address of an account is changed by the person or an administrator. |
| Provider turned off | Events are still handled when the provider is set up but turned off. | A person who left must be unlinked whatever the sign-in page offers. |
| Notice and audit | `idp.notification` for every accepted event (details: `idp`, `event`, `user_found`, `stale`), a `failure` of it for a refused request (anonymous failures are capped like other anonymous failures), `identity.revoke` for the user that lost the identity, and `user.state_set` when the user was suspended. The security notice follows `identity.revoke`. No subject of Apple, address or token is stored. | The user learns that a way into the account is gone. |

### Self-service link and unlink

The account page (`/account`) lists the linked accounts and offers the providers of the tenant that are not linked yet.

| Topic | Decision | Reason |
|---|---|---|
| Proof | A user with a password types it for each link and unlink. A user without one needs a sign-in younger than 10 minutes (`login.RecentAuth`). | A session left open in a browser must not be enough to add a way in. |
| Address | The address at the provider need not match the account. The identity must not belong to another user (`ErrIdentityTaken`), and the page does not say whose it is. | The person proves the account at the provider by signing in there, and the subject is unique. |
| Flow | The same start, callback and last step as a sign-in, with a state in link mode that holds the user and the single sign-on session. Nothing is linked at the callback. The last step, a same-site redirect, checks the binding cookie and that the browser has that session, then links. | Apple's form post carries no session cookie. A flow that finishes in the wrong browser or session links nothing. |
| Provider | The provider is asked to make the person sign in again (`prompt=login` where the provider takes it; Google gets `prompt=select_account`, so the account chooser is shown). | The account of a browser that stayed signed in at the provider is not linked without the person seeing it. |
| Last way to sign in | `directory.RequireOtherSignInMethod(ctx, q, tenant, user, SignInMethod{Kind, ID})`, inside a transaction that holds the lock of the user row. It counts the password and the linked accounts. Passkeys, LDAP, OIDC and SAML identities add their count there. | One rule, one place. |
| Notice and audit | `identity.link` and `identity.unlink` with `self: true`; the security notice mail follows both. | The user learns of a new way into the account. |
| Second factor | Not asked at the link. The policy and the factors of the user still apply when the linked account signs in. | The new identity is one more first factor. |

### Default roles and allowed domains

| Question | Decision |
|---|---|
| Who gets `default_roles`? | Only a user that the sign-in creates, in the transaction that creates it. Not a user that exists, not one that the sign-in links to, never at a later sign-in. A role that was deleted is skipped. |
| Who may name a role? | The API applies the escalation rule of role assignment: the role has to exist, and the caller needs every `tugra:` permission that it holds. Without it a settings writer could make every sign-up an administrator. The configuration file is the owner's authority: it checks only that the role exists. |
| Where do `allowed_domains` apply? | At every sign-in with the provider, browser and native, before the user is looked up or created, so a list that is set later also locks out users that exist. Not at the self-service link, which is not a sign-in. |
| How is a domain matched? | Exact match of the lower-case domain of the verified address. No subdomains, no wildcards, no case folding in the list (a list with upper case is refused). |
| Google `hd`? | With a list, the `hd` claim has to be there and in the list, besides the address. A consumer account has none and is refused. |
| Apple? | The address only. The relay address matches nothing unless its domain is listed. |

### Native ID token exchange

A mobile app signs in with the SDK of Google or Apple and gets an ID token. Its **backend** sends that token to `POST <issuer>/sign-in/social` and gets tokens, or the same second-factor challenge as the password sign-in.

- **Backend only.** The call is part of the direct API: it needs a confidential client with the `direct_sign_in` grant and HTTP Basic. A public client (the app itself) is **not** supported. The app cannot keep a secret, and anyone could then call the endpoint with a stolen ID token. If you need it, ask your backend to call Tugra.
- **Nonce from Tugra.** `POST <issuer>/sign-in/social/nonce` gives a random nonce, valid 5 minutes, bound to the client and the provider, used once. The app gives it to the SDK, and the ID token has to carry it. It is always required. There is no setting to allow tokens without a nonce: that would turn a stolen token into a login. Apple may send the nonce as given or as its lowercase SHA-256 in hex, Google only as given. The nonce is used up only by a token that was verified, so a backend may retry after `503`.
- **Replay.** The SHA-256 of the whole ID token is kept in PostgreSQL until the token expires (plus a minute of skew). A second use is refused, on every replica. The same table as other one-time tokens holds it.
- **Audiences.** The token has to be for `client_id` or one of `additional_client_ids` (at most 10 per provider). With more than one audience in the token, `azp` is required, and any `azp` has to be one of ours (OpenID Connect Core 3.1.3.7). The iOS app of Apple has the bundle id as audience, the Android and iOS apps of Google have their own client ids.
- **Same rules as the browser.** Linking, `allow_sign_up`, `email_verified`, the cleanup of an account that was never verified, the second factor, the limits, the audit events and `amr` (`["fed"]`) and `idp` are the code of the browser flow (`directory.ResolveSocial`). The name that Apple lets the app send is not signed: it is cut to 200 characters, control characters are removed, and it is used only for a new user.
- **Sessions.** The session repeats `idp`, so a refresh keeps `amr` and `idp`. After a second factor the `amr` is `["fed", "otp", "mfa"]`.
- No new dependency and no setting but `additional_client_ids`. The endpoints of the providers stay constants, so there is no egress rule to apply.

### Tests with a fake provider

No real credentials exist, so every test runs against a **fake OpenID Connect provider** (package `internal/idp/idptest`), which is an `httptest` TLS server with an authorization page (query and `form_post`), a token endpoint that checks the client secret (Google) or verifies the ES256 client-secret JWT against a test key (Apple), the PKCE verifier and single use of the code, and a JWKS endpoint with several keys and rotation. It signs ID tokens with switches for each defect: wrong `nonce`, `aud`, `iss`, expired, not yet valid, algorithm `none` and HS256 with the public key as the secret, unknown `kid`, `email_verified` as `false`, `"false"`, `"true"`, missing, no email, a huge token, a slow answer, a redirect, a `500`, a JWKS that is too large.

- **Provider layer** (unit): the validation matrix above, the Apple secret (claims, ES256 verifies with the public key, expires), the cache and the rotation (unknown kid, refetch limit, failed refetch with cached key), the size and time limits, the host allowlist.
- **Linking** (real PostgreSQL, table driven): every rule, with one mutation check on the line that clears the password hash and ends the sessions of an unverified account; races of two first sign-ins and of unlink against another unlink; the last-method rule.
- **Flow** (full stack in process with the fake): state replay, state of another tenant, state after expiry, callback without cookie at continue, ticket reuse, an Apple-style cross-site POST with no cookie, each failure of the table above going to the page or to the application, MFA after a social sign-in under `off`, `optional` and `required`, `prompt=none`, `prompt=login`, `idp_hint` with a custom `login_url`, disabled and unknown providers, `amr` and `idp` in the tokens and after a refresh.
- **Fuzz targets** for what parses untrusted input: the ID token claims decoder (boolean or string `email_verified`), the Apple `user` form field, the callback parameters. Each is added to the list in `ci.yml`.
- **End to end** (browser, the panel run of `web/e2e`): the binary is built with `-tags fakeidp`, which adds an environment variable (`TUGRA_FAKEIDP_URL`) that points the two providers at a fake server. That server is `internal/idp/idptest/cmd/fakeidp`, the same fake as the tests use, started by the Playwright configuration on a loopback port. A release build has no such variable: the `test` job of `ci.yml` checks that the name is not in the release binary, and Go tests of `cmd/tugra` and `internal/idp` check it too. `web/e2e/social.spec.ts` starts the flow with `idp_hint` and exchanges the code, links to an account that exists, cleans an account with an unverified address, signs in with Apple (cross-site form post), cancels at the provider, goes through the second factor under `required`, and unlinks in the panel. `panel.spec.ts` and `visual.spec.ts` cover the screens. The fake keeps one person for each provider and tenant, so the light and dark runs in parallel do not meet.
- The tests prove the behavior that the documentation of Google and Apple describes. They cannot prove that the documentation is right. See the first owner step below.

### What the owner does by hand

1. **Google.** In the Google Cloud console create a project and an OAuth consent screen, then a credential of the type "OAuth client ID", "Web application". Add the redirect URI `https://<public host>/t/<tenant>/login/social/google/callback` for each tenant. Copy the client id and the client secret into the tenant (panel, API or file).
2. **Apple.** In the Apple Developer account create an App ID with "Sign in with Apple", a **Services ID** (this is the `client_id`), and in its configuration the domain and the return URL `https://<public host>/t/<tenant>/login/social/apple/callback` (https only, no `localhost`; Apple verifies the domain with a file). Create a **Key** with "Sign in with Apple" and download the `.p8` once (this is the private key; the key id and the team id are shown in the account). To send email to "hide my email" addresses, register the sending domain or address with Apple's private email relay, or those mails are lost.
3. **Smoke test with real accounts**, before the feature is announced: sign in once with each provider, and check that the first sign-in creates the user (if `allow_sign_up` is on), that the second one finds the same user, that an existing user with the same email is linked, and that the Apple name is stored. The design makes assumptions about Apple that no test of ours can prove (see the risks).
4. Allow outbound HTTPS from Tugra to the provider hosts.

The documentation (`docs/social-login.md`, linked from the README, [tokens.md](tokens.md), [installation.md](installation.md) and the management API page) must say: how the application asks (`idp_hint`), the redirect URIs and where to find them, the two steps above, what auto-linking does and the clean-up of an unverified account, that Apple's relay address is a different account, that `allow_sign_up` is off by default, that the second factor of the tenant still applies, the `amr` and `idp` values, how to unlink, the egress hosts, and the audit events.

### What differs from the design

What the build changed, found while writing it. The rules above hold.

- **State and ticket.** The state holds the id of the login request and the PKCE verifier **sealed** with the encryption key (`Box.Seal`, bound to the tenant and the purpose), not a hash of the request id. The ticket carries the request id sealed as well. The binding cookie is a hash, as designed. The reason is that the callback needs the real id to find the stored request again, and a hash cannot give it back.
- **Button text.** The built-in page says "Continue with Google" and "Continue with Apple", not "Sign in with ...", because the same page is also the first step for a person who has no account and may get one.
- **Errors of the callback.** A request that is too often made is answered with the error page ("Cannot sign in", `429`, `Retry-After`), also before the state is known. After the state is known the person goes back to the sign-in page or to the application with `temporarily_unavailable`.
- **Audit reason.** The audit event `session.end` of a link that cleaned an account has the reason `account_cleaned`. The reasons of a failed `user.sign_in` and the metric reasons are the ones in the table above.
- **Signing in again at the provider.** The authorization endpoint keeps a marker in the stored request when the application asked for `prompt=login` or a `max_age`, with the `max_age`. Generic providers and Microsoft get `prompt=login&max_age=0` (so that they put `auth_time` in the token), SAML gets `ForceAuthn`, Google and GitHub `prompt=select_account` (Google documents no `prompt=login`, and sending it instead would drop the account chooser), Apple nothing. The parameters pass through the browser, so for generic, Microsoft and SAML providers the answer has to show a sign-in that is new enough (`auth_time`, `AuthnInstant`, one minute of skew), else it is refused (`sign_in_not_fresh`). A missing value is a refusal too: OpenID Connect requires `auth_time` with `max_age`, and Entra ID has it as an optional claim that the registration has to add. That value then is the `auth_time` of the session. Google, Apple and GitHub cannot show anything and are not refused (applications that send `prompt=login` with `idp_hint` would break). Without such a request `auth_time` stays the time the person came back: an older time from the provider would fail the recent sign-in check of the account page (`login.RecentAuth`) however often the person signed in again. The limits are documented, and step-up is for the backend to check with `amr` and `mfa`. Linking on the account page asks for a new sign-in and does not check it.
- **Identities of deleted users.** A replica of an older release deleted a user and left the identity. The sign-in removes such an identity in its own transaction and treats the person as new, and a maintenance task purges them.
- **Panel address.** Before the first save the panel has no `redirect_uri` from the API, so it shows the address it expects, made from the address of the browser and the tenant. After the save it shows the one of the API. They are equal when `TUGRA_PUBLIC_URL` is the address that the browser uses. If a reverse proxy changes the host, trust the saved value.
- **Helm chart.** A `NetworkPolicy` closes the outbound traffic, so the chart has `networkPolicy.egress.https` (ports empty by default) to allow HTTPS to the four hosts.
- **Upgrade test.** `scripts/upgrade-test.sh` already ran the code of the tree on the database of the last release, which applies migration 00039, and then started the old release again on it. It now also reads the new endpoints for the old data: no providers, no linked identities.

### Implementation lanes

Five lanes with few shared files. **A must merge first** (the schema and the interfaces); B can start at once because it does not touch the database. D starts when A is merged, C when A and B are merged, E last.

| Lane | Content | Main files | Depends on |
|---|---|---|---|
| **A** Schema, store, linking | the migration; `internal/idpstore` (provider settings, encryption, `config_locked`, lock and define for the file); `internal/directory/identities.go` (`ResolveSocial`, `ListIdentities`, `UnlinkIdentity`, the errors); sqlc queries; the re-encryption additions in `internal/maintenance`; tests with a real database | `internal/db/migrations`, `internal/db/queries`, `internal/idpstore`, `internal/directory`, `internal/maintenance` | nothing. Merges first. |
| **B** Provider layer | `internal/idp`: the `Provider` interface, Google and Apple, the ID token validation, the Apple client secret, the JWKS cache, the HTTP client, the fixed endpoints; `internal/idp/idptest` (the fake provider) | `internal/idp/...` | nothing (no database) |
| **C** Flow | `internal/social`: start, callback, continue; the `idp_hint` handling in `internal/oauth`; the buttons on the built-in page and the page error text (`internal/login`); the `social` source of the second step; `amr` and `idp` in sessions and tokens (`internal/session`, `internal/sso`, `internal/token`); rate limit purposes; audit events of the flow; metrics; the wiring in `internal/server`; the `fakeidp` tag | `internal/social`, `internal/oauth`, `internal/login`, `internal/session`, `internal/sso`, `internal/token`, `internal/ratelimit`, `internal/server` | A, B |
| **D** Management | API routes, types and rules for providers and identities; `docs/openapi.json`; the declarative keys, validation, apply and release; `examples/tugra.yaml`; `docs/audit.md`, `docs/management-api.md`, `docs/declarative-config.md` | `internal/api`, `internal/declarative`, `docs` | A |
| **E** Panel, docs, e2e | the panel screens and tests; `docs/social-login.md`, `docs/tokens.md`, `docs/installation.md` (egress, metrics), the chart notes; the Playwright run against the fake and the release-binary check; the upgrade test | `web/src`, `docs`, `scripts/e2e`, `charts` | C, D |

Interfaces between the lanes (the shapes, names may change in review):

```go
// A: internal/directory (as merged)
type SocialClaims struct { Provider, Subject, Email, Name string; EmailVerified, PrivateEmail bool }
type SocialResult struct { User User; IdentityID pgtype.UUID
    Outcome string /* OutcomeSignedIn "signed_in", OutcomeLinked "linked", OutcomeCreated "created" */
    How string /* HowEmail "email", HowSignUp "sign_up", HowInvitation "invitation"; empty for signed_in */
    EmailVerifiedBefore, PasswordCleared, SessionsEnded bool }
func ResolveSocial(ctx context.Context, pool *pgxpool.Pool, tenant string, c SocialClaims, allowSignUp bool) (SocialResult, error)
// errors: ErrSocialEmailMissing, ErrSocialEmailNotVerified, ErrSocialSignUpDisabled, ErrSocialUserNotUsable,
//   ErrLastSignInMethod; ErrInvalid for an unknown provider, a bad subject and the system realm
type Identity struct { ID pgtype.UUID; Provider, Email string; CreatedAt, LastSignInAt time.Time }
func ListIdentities(ctx context.Context, pool *pgxpool.Pool, tenant string, user pgtype.UUID) ([]Identity, error) // ErrNotFound for an unknown user
func UnlinkIdentity(ctx context.Context, pool *pgxpool.Pool, tenant string, user, identity pgtype.UUID) error     // ErrNotFound, ErrLastSignInMethod

// A: internal/idpstore (as merged). The same Config is what a write takes; a secret left out is kept
// only while client_id (and for Apple team_id and key_id) stay the same. The system realm gets ErrNotFound.
type Config struct { Provider, ClientID string; Enabled, AllowSignUp bool; ClientSecret []byte; TeamID, KeyID string; PrivateKey []byte }
type Stored struct { Provider, ClientID string; Enabled, AllowSignUp bool; TeamID, KeyID string
    ClientSecretSet, PrivateKeySet, Locked bool }
type Ref struct{ Tenant, Provider string }
func NewStore(pool *pgxpool.Pool, box *encrypt.Box) *Store
func (s *Store) Effective(ctx, tenant, provider string) (Config, error)   // decrypted, for the flow; ErrNotFound
func (s *Store) Enabled(ctx, tenant string) ([]string, error)             // enabled and complete, for the page buttons
func (s *Store) Get(ctx, tenant, provider string) (Stored, error)         // ErrNotFound
func (s *Store) List(ctx, tenant string) ([]Stored, error)
func (s *Store) Put(ctx, tenant string, c Config) error                   // ErrInvalid, ErrManaged, ErrNotFound
func (s *Store) Delete(ctx, tenant, provider string) error                // ErrNotFound, ErrManaged
func (s *Store) Define(ctx, q *dbgen.Queries, tenant string, c Config) (action string, err error) // file: created, claimed, updated or ""
func Locked(ctx, q *dbgen.Queries) ([]Ref, error)                          // what the file defined last time
func Release(ctx, q *dbgen.Queries, r Ref) error                           // a block left the file: unlock, keep
func Valid(provider string) bool
// Reencrypt, Pending, Unreadable and Name make it a secretStore of cmd/tugra, so the key rotation and the key check cover it.

// B: internal/idp (built, see the notes below the block)
type Provider interface {
    Name() string
    ResponseMode() string                            // "query" or "form_post"
    AuthURL(p AuthParams) string                     // fixed endpoint, never from config
    // nonce is the value sent in the authorization request; the token must carry it.
    Exchange(ctx context.Context, cfg ClientConfig, code, redirectURI, verifier, nonce string) (Claims, error)
}
type AuthParams struct{ ClientID, RedirectURI, State, Nonce, CodeChallenge string }
type ClientConfig struct { ClientID string; ClientSecret []byte; TeamID, KeyID string; PrivateKey []byte }
type Claims struct { Subject, Email, Name string; EmailVerified, PrivateEmail bool }  // Email normalized
// errors: ErrUnavailable (provider or network), ErrInvalidToken (anything wrong with the token),
//         ErrBadClient (invalid_client: configuration), ErrBadGrant (code refused), ErrInvalidKey (.p8)
type Registry interface{ Provider(name string) (Provider, bool) }
func Default(client *http.Client, opts ...Option) Registry   // WithObserver(func(provider, endpoint string, d time.Duration))
func NewClient() *http.Client                                // the limits of the design
func ParseAppleUser(raw string) string                       // display name from the unsigned "user" form field
func ValidatePrivateKey(pem []byte) error                    // for saving an Apple key
```

Notes on what lane B built, where it differs from the shapes above:

- `Exchange` has the extra argument `nonce`: the ID token must carry the nonce of the request, and the layer is where the token is validated, so the flow passes the stored nonce in.
- Four errors, not two. `ErrBadClient` (the token endpoint says `invalid_client` or `unauthorized_client`, or the Apple secret cannot be made: a configuration error of the tenant, answered with `server_error`) and `ErrBadGrant` (the code was refused: expired, used, wrong PKCE verifier: `access_denied`) are told apart from `ErrUnavailable`. `ErrInvalidKey` is returned for a `.p8` key that is not PKCS#8 EC P-256. No error text holds anything the provider said.
- A token with no `email` is not an error of the layer: `Claims.Email` is empty and the flow refuses it (`ErrSocialEmailMissing`).
- The Apple name is not in `Claims`: the flow takes it from the unsigned `user` form field with `ParseAppleUser`, and only for a user it creates.
- `Endpoints` (issuers, authorization, token and JWKS URL) is a struct that `NewGoogle` and `NewApple` take; `Default` passes the constants. A build with `-tags fakeidp` reads the variable `TUGRA_FAKEIDP_URL` (the base address of a fake from `idptest`) in `Default`; no other build contains the file or the name, and a test builds the package with and without the tag and looks for the name in the binaries. Over plain `http` only in that build.
- `Observer` reports the duration of each provider request; the flow passes `metrics.IDPRequest`.
- The JWKS cache is per provider instance, so `Default` must be called once and the registry shared.

The definition of done of each lane is in its issue. Every lane follows the rules of the brief: tests first with a real database, a mutation check on the security line, fuzz targets for new parsers, `docs/openapi.json` regenerated, `docs/audit.md` and the metrics table updated, no new dependency unless justified (the JOSE library in use, `go-jose`, is enough for RS256 and ES256).

### Risks, in order

1. **Auto-link is account takeover if the provider's email claim is wrong.** Mitigated by the verified rule, the known-`sub`-first rule and the clean-up of unverified accounts, but a provider account that holds an address that it never verified, or an address that changed hands, is outside what Tugra can see. A tenant that cannot accept this leaves `allow_sign_up` off and does not enable the provider for applications with sensitive roles. The audit event `identity.link` is the trail.
2. **Login CSRF and the cross-site callback of Apple.** The two-step callback and the `Lax` binding cookie are what make `form_post` safe. A mistake in the cookie flags, or a shortcut that signs in at the callback, brings the attack back. Tests with a cookie-less cross-site POST must exist and must fail first.
3. **ID token validation and outbound traffic.** Algorithm confusion, wrong `aud` or `iss`, a missing nonce check, an unbounded body, a slow provider holding connections, a cache that never refreshes after a rotation, and an egress policy that blocks the provider hosts. The fake provider has a switch for each, and the metrics show the rest.
4. **Assumptions about Apple that no offline test can check:** that the token endpoint accepts PKCE, the types of `email_verified` and `is_private_email`, that `email` is in the ID token at every sign-in, the name only the first time (and unsigned), and the relay mail rules. PKCE is one constant per provider so that it can be turned off for Apple without a redesign. The smoke test with a real account is part of the definition of done of the epic.
5. **The first self-registration and users without a password.** With `allow_sign_up` on, anybody with a Google account can make a user; users that have no password and may later be locked out when the last identity is unlinked or the provider account is closed (the password reset is their way back). The last-method rule is enforced in one transaction with the row locked. Rate limits and audit events bound the abuse, and the default is off.

## Outgoing requests to administrator URLs

Several features call a URL that an administrator typed: back-channel logout, generic OpenID Connect and SAML providers, LDAP, the SMS webhook. A tenant administrator is not the operator, so such a URL is untrusted input (SSRF). Rules, all in `internal/egress`, the only package that may open these connections:

- The dialer resolves the name once, checks every address of the answer and connects to the checked address itself. One forbidden address in the answer refuses the host. A second lookup never happens, so DNS rebinding cannot swap the address.
- Refused: loopback, private (RFC 1918, unique local), link-local (including both metadata addresses), `100.64.0.0/10`, multicast, unspecified, reserved and documentation ranges, NAT64 and 6to4 (they carry an IPv4 address), IPv4-mapped forms of all of these, and the names `localhost`, `*.localhost`, `*.local`, `*.internal`, `*.localdomain`, `*.home.arpa`.
- `https` only, port 443 only (a caller names more, such as 636 for LDAPS), no user info, no fragment, no proxy from the environment (it would connect to an address nobody checked), TLS 1.2 or higher.
- No redirects. A caller may allow up to n for one request; every hop is checked like the first request.
- Answer limit 1 MiB, counted after decompression, and a body without `Content-Length` is cut at the limit with an error, never silently. Total time 5 seconds, redirects and body included. Callers may set other values.
- Errors are classes, never the status or the body of the target, so that a "test connection" button cannot be used to scan a network.
- `TUGRA_OUTBOUND_ALLOWED_HOSTS` is the operator's exception for exactly the listed hosts, `host:port` pairs, addresses and ranges. It is read from the environment only. It is not in the database, the management API, the panel or the declarative file, because whoever can set it can reach the network behind Tugra. `TUGRA_OUTBOUND_ALLOW_LOOPBACK_HTTP` is for tests and local development, off by default and logged at startup.
- The existing `idp.NewClient` stays for the fixed Google and Apple hosts, where the host allow-list already limits it.

## Generic OpenID Connect provider

Decided for issue #328, in three steps: this design, then the data model with the management API and the configuration file, then the flow with the panel and the guides. Until the third step a generic provider can be stored but nobody can sign in with it.

### What a generic provider is

A tenant can have several providers of type `oidc` besides the fixed `google` and `apple`. Each has a **slug** that is its key. The slug is what the sign-in URL, `idp_hint`, the `idp` claim, `identities.provider` and the audit details already use for Google and Apple, so those places do not change.

- The slug matches `^[a-z][a-z0-9-]{1,30}[a-z0-9]$` (3 to 32 characters, lower case, no `--`). `google` and `apple` are reserved, and so are `oidc`, `social`, `callback` and `test`.
- The type is not a column that can differ from the key: `google` and `apple` are the types of their own key, every other key is `oidc`. A generated column (`type`) says it, so a query can ask for it and no write can break it.
- A tenant has at most 10 generic providers. The check runs in the transaction that creates one, under the lock that serializes configuration writes.
- Google and Apple keep their keys, rows, settings and URLs. Nothing is renamed.

### Settings

| Setting | Rule |
|---|---|
| `issuer` | https URL, no query, no fragment, no user info, no trailing slash (it is compared as a string, never normalized). Required. |
| `client_id` | As for Google. Required. |
| `client_secret` | Write only, encrypted like the Google secret (`idp_secret/<tenant>/<slug>`). Required, and again when `client_id` or `issuer` changes. A public client (no secret) is not supported: PKCE is always on, but the token endpoint is called as a confidential client. |
| `scopes` | Extra scopes besides `openid email profile`; at most 10 tokens of printable ASCII without space, quote or backslash. `openid` itself cannot be removed. |
| `button_label` | Text of the button of the sign-in page; 1 to 40 characters without control characters; shown by the page, escaped. Default: the slug. |
| `enabled`, `allow_sign_up`, `allowed_domains`, `default_roles` | As for Google and Apple (#339). |
| `link_by_email` | Default `false`. See the account takeover rule. |
| `email_trust` | `claim` (default) or `allowed_domains`. See the ID token rules. |

The endpoints are not settings. They come from the discovery document.

### Account takeover rule

A tenant administrator who may only write identity providers could point a generic provider at a server of their own, make it say that any address is verified, and so be linked to any user. Therefore:

- A generic provider never links a new identity to an existing user by address unless `link_by_email` is `true`. With `false`, an address that an existing user holds (active or invited) refuses the sign-in (`account_exists`). The person signs in the way they did, and links the identity on the account page, which proves they hold the account.
- `link_by_email: true` needs `allowed_domains` to be set. The API and the file refuse the combination without it.
- Changing any setting of SMTP, LDAP or an identity provider, `link_by_email` among them, needs the caller to hold every `tugra:` permission (the escalation rule: these settings can take over any user, so they are for a caller who could be any user). The configuration file is the operator and is exempt. The administrators of the tenant are told of a change by a security notice.
- Linked identities stay when a source is changed to another server or certificate. Binding them to either would break sign-in at a routine server move or certificate rotation, and only a caller who could be any user can make the change.
- Whatever the setting, a user who holds any `tugra:` permission through a role is never linked by address (`account_privileged`), see [Linking exceptions](#linking-exceptions). Such a user can link an identity on the account page.
- Sign-up and a known identity are not affected: a known `(provider, subject)` signs its user in as for Google.

### Issuer swap

The issuer of the provider is stored on the identity row at the moment of the link (`user_identities.issuer`, empty for Google and Apple). A sign-in whose provider has another issuer now than the identity has refuses with `issuer_changed`, so old `sub` values cannot attach to another identity provider after a delete and create under the same slug. The API also refuses to change the `issuer` of a provider that has identities (`409`), with the message to create a new provider instead.

### Discovery and keys

- Discovery is `GET <issuer>/.well-known/openid-configuration`. The document has to be JSON, its `issuer` has to equal the configured one exactly, and `authorization_endpoint`, `token_endpoint` and `jwks_uri` have to be https URLs that pass `egress.CheckURL`. They may be on other hosts than the issuer (Google's are); each request is checked by the egress dialer anyway, so a host on a private address needs the operator's `TUGRA_OUTBOUND_ALLOWED_HOSTS`.
- **The setting is `outbound_allowed_hosts` in words and `TUGRA_OUTBOUND_ALLOWED_HOSTS` in the environment.** This feature adds no allow-list of its own and no way to widen it.
- Every request (discovery, JWKS, token) goes through `internal/egress` with the purpose `oidc`: https, port 443, no redirects, no proxy, 256 KiB for documents and keys, 1 MiB for the token answer, 5 seconds.
- The discovery document is cached per provider for the time of its `Cache-Control: max-age`, at least 1 minute and at most 1 hour, 15 minutes if there is none. The JWKS has the same rule. An unknown `kid` makes one refetch, and no more than one per minute per provider; a flood of tokens with unknown `kid` values costs one request a minute. The cache holds at most 256 providers (the oldest entry leaves) and at most 100 keys per provider; a document with more keys is refused. A changed `issuer`, client id or secret of a provider drops its entries.
- The authorization endpoint is only a redirect target for the browser. It is built from the document and needs no request from Tugra.
- `token_endpoint_auth_methods_supported` decides how the secret is sent: `client_secret_basic` if the document lists it or says nothing, else `client_secret_post`; a document that lists neither is refused.

### The ID token

The rules of the Google layer apply: signature by a key of the JWKS, `iss` equal to the issuer, `aud` has the client id (and `azp` equals it if `aud` has more values), `exp`, `nbf`, `iat` with the usual skew, `nonce` equal to the one issued. Besides:

- Algorithms: `RS256`, `ES256`, `PS256`. No `HS*`, no `none`, no other. A key whose `alg` or `use` does not fit is not used.
- PKCE S256 and `nonce` are always sent, whatever the document says.
- **`email_verified`.** The default (`email_trust: claim`) accepts the address as verified if the claim `email_verified` is `true` (boolean or the string), or, when the token has no such claim, if `xms_edov` is `true` (Microsoft Entra: the owner of the domain of the address was verified). Entra's `email` and `preferred_username` otherwise prove nothing: any user can often edit them. A token without a verified address can sign in a known identity but cannot create or link one.
- `email_trust: allowed_domains` is the administrator's explicit choice for a provider that does not send the claim (Entra without `xms_edov`, a Keycloak that has no verified mail): the address counts as verified if its domain is in `allowed_domains`, which has to be set then. The guide says what that trusts: the directory of the provider is authoritative for those domains.
- `sub` is the only key of an identity. `email`, `name` and `hd` do not decide who signs in.

### Microsoft Entra ID

Entra serves the discovery document of `https://login.microsoftonline.com/<tenant-id>/v2.0` with the issuer `https://login.microsoftonline.com/<tenant-id>/v2.0`. The multi-tenant endpoints `common`, `organizations` and `consumers` return a document whose issuer is a template (`{tenantid}`) and whose tokens carry the issuer of the signing-in person's own tenant. **They are refused**: the issuer cannot equal the configured one, and accepting any issuer of that family would let every Entra tenant in the world sign in. The save refuses an issuer on `login.microsoftonline.com` whose first path segment is one of these three, or that has a template, with a message that says to use the tenant id. A multi-tenant application can be one provider for each tenant it serves.

### Management API, file and panel

- The routes of `/identity-providers/{provider}` take a slug; `type` (`oidc`) is in the body, fixed by the path: a key that is not `google` or `apple` is a generic provider. The body has the settings above and never a secret; `client_secret_set` says there is one.
- `POST /identity-providers/{provider}/test` fetches the discovery document and the JWKS of a saved provider and answers `{ "ok": true }` or `{ "ok": false, "error": "<class>" }`. The class is one of the egress classes (`blocked_address`, `blocked_scheme`, `too_large`, `timeout`, `unreachable`, `bad_response`); a document that is not valid (wrong issuer, missing endpoint, bad JSON) is `bad_response`. No body, no status, no header and no address of the target is returned or logged. The call is rate limited per tenant and audited.
- The file (`identity_providers` with `type: oidc` and `slug`) defines and locks providers like it does for Google and Apple, and may set `link_by_email` (the operator is exempt from the caller rule, not from `allowed_domains`).
- The panel has a screen to add, test and remove providers, and the sign-in page has one button for each enabled provider, labelled with `button_label`.
- Audit: `idp.update` (existing) for create, replace and remove, with `type` and without secret, issuer or client id in the details; `idp.test` for the test, with the class. Metrics: the label `provider` of the sign-in counters is the slug, so the number of values is bounded by 10 generic providers for each tenant; the metric maps any slug to `oidc` to keep the label set fixed, and the egress counter uses the purpose `oidc`.

### Migration

One migration, expand only: the check that limits `provider` to `google` and `apple` is replaced by the slug pattern, and the columns `issuer`, `scopes`, `button_label`, `link_by_email` and `email_trust` (all with defaults) are added to `identity_providers`, with `issuer` added to `user_identities`. The previous release does not read them, lists no generic row on the sign-in page (its query names the two providers) and treats an unknown row as it treats any it does not know.

### Limits, in one place

At most 10 generic providers for each tenant; 10 extra scopes; slug 3 to 32 characters; label 40; discovery, JWKS and token answers 256 KiB, 256 KiB and 1 MiB; 100 keys; 256 cached providers; one forced JWKS refetch a minute for each provider.

### Tests

A fake OpenID Connect server in `idptest` (discovery, JWKS with rotation, token endpoint, configurable claims and algorithms). Tests of the egress rules at the provider level: a private address, a redirect to a private address, a resolver that changes its answer, an oversized and a slow answer, an issuer mismatch, a template issuer, unknown `kid` with the rate limit, an `HS256` and a `none` token. Tests of the takeover rule: `link_by_email` default, with and without `allowed_domains`, a privileged user, an issuer swap. Fuzz targets for the discovery document and the slug.

### What stays out

SAML, LDAP and back-channel logout use the same egress package but are other issues. `private_key_jwt` and `client_secret_jwt` client authentication, a public client without a secret, the `userinfo` endpoint, refresh of provider tokens and logout at the provider are not part of this. Tugra never keeps a token of the provider.

## SAML service provider

Decided for issue #329, in three steps: this design with the library and the validation of a response (the package `internal/saml`, with the signature-wrapping test corpus), then the provider settings, the sign-in flow and the assertion consumer service, then the metadata of Tugra, signed requests, the panel and the guides. Tugra here is the service provider (SP) of a company's SAML identity provider (IdP): ADFS, Entra ID, Okta, Shibboleth. Tugra as an IdP for applications is another issue.

### Library

The XML signature check is the part of SAML that fails worst: signature wrapping, parser differences, comments inside a name. Tugra does not write it.

| Candidate | Verdict |
|---|---|
| [`russellhaering/goxmldsig`](https://github.com/russellhaering/goxmldsig) with [`russellhaering/gosaml2`](https://github.com/russellhaering/gosaml2) | **chosen.** About 4,000 lines in all, only the service-provider side, no HTTP layer, no session, no store. Three small dependencies (`beevik/etree`, `jonboulle/clockwork`, `mattermost/xml-roundtrip-validator`). Both are maintained: the pinned versions are the latest (gosaml2 v0.12.0, goxmldsig v1.6.1). |
| [`crewjam/saml`](https://github.com/crewjam/saml) | Both sides in one module, with middleware, sessions and a JWT library that Tugra does not need. More surface to audit and to keep current; it has had advisories for the handling of signed content (for example GO-2026-6909, a `NameID` in a foreign namespace). |
| Our own on `encoding/xml` and `crypto` | Canonicalization, reference resolution and the parser mutations of `encoding/xml` would all be ours. No. |

**Audit state.** Neither library has a published audit that we know of. Both have fuzz targets in their repositories and a security policy. The versions are pinned at or above every fix of the published advisories: goxmldsig 1.1.0 (CVE-2020-15216, a signature validation bypass), gosaml2 0.6.0 (CVE-2020-29509, `encoding/xml` parser differences that skip the check) and 0.5.0 (GHSA-5684-g483-2249, inherited from goxmldsig). `govulncheck` runs on every pull request, and `renovate` proposes updates. This is the dependency decision asked for in #329; the licenses are MIT, Apache-2.0 and BSD (`scripts/licenses/licenses.sh check`).

**What the library does and does not do.** It canonicalizes and verifies a signature against a set of trusted certificates, and returns the signed element, re-parsed from the canonical bytes, so what is read afterwards is what was signed. It checks the version, the issuer, the status, the recipient and a destination that is present. It does not: refuse a response that has two assertions or an assertion that is not a child of the response, require a destination, require `InResponseTo`, require an audience restriction (it only sets a flag), check the end of the conditions with any tolerance, or refuse SHA-1. We test the bypasses that are known and add these rules ourselves, in `internal/saml`.

### What Tugra checks around the library

In this order; the first failure ends the sign-in. Each has tests in the corpus.

1. **Before the library sees the document.** Base64 text of at most 512 KiB (the POST binding is the XML itself, a compressed document is refused). The XML is read once with `encoding/xml`: no DTD, no entity, no processing instruction other than the XML declaration, UTF-8 only, at most 64 levels and 20,000 elements. Exactly one `Response` and exactly one `Assertion` anywhere in the document (this is what stops the wrapping attacks that hide a second assertion in `Extensions`, `Advice` or a signature `Object`), no `EncryptedAssertion` (not supported), no repeated `ID` or `Id` value, at least one and at most two signatures, and no signature or digest method but RSA or ECDSA with SHA-256, SHA-384 or SHA-512. SHA-1 is refused.
2. **The signature**, by the library, against the signing certificates stored for the provider, any of them (a rollover has two for a while). The certificate inside `KeyInfo` is only a hint: it has to equal a stored one, and it has to be valid now. The response is accepted if the response is signed or the assertion is, and the assertion read is the signed one.
3. **The content**, from the signed element only: the issuer of the response and of the assertion equals the entity id in the stored metadata; the status is success; the **destination is present and equals our assertion consumer service address**, and so is the recipient of the subject confirmation; **`InResponseTo` of the response and of the subject confirmation equals the id of the request that this browser started** (a response without it is refused, which is also how an IdP-initiated sign-in is refused); the subject confirmation is `bearer` and has not ended; the conditions have a `NotOnOrAfter`, `NotBefore` if present has begun, the window is at most 24 hours, and **every audience restriction names the entity id of this provider**. A tolerance of 60 seconds is used for the clocks. The name identifier is trimmed and has no control character and at most 512 bytes. Attribute values that are longer than 2,048 bytes are dropped.
4. **Replay.** The id of the assertion is recorded in a table of PostgreSQL (not in memory: a second replica must refuse it too) with its end time plus the tolerance; a second use fails. The state of the flow is also single use.

Comments in text: Go reads all the text of an element, and the canonical form that is signed has no comments, so `ada@example<!-- -->.com` is read as `ada@example.com`, the signed text, and a comment that hides text from a parser that reads the first text node only (`ada@example.com<!---->.evil`) changes the signed text and fails the signature. Both are tests.

### The corpus

`internal/saml/response_test.go` builds responses with a test identity provider (`internal/saml/samltest`, the same library signs them): valid with a signed assertion, a signed response, both, ECDSA, SHA-512 and a rollover of two certificates; and refused for tampering with the name, an attribute or the audience (in both signing modes), an unsigned response, SHA-1, a key that is not stored, an expired certificate, wrong issuer, audience, destination and recipient, a missing destination or `InResponseTo`, another request, expired, not yet valid, a window that is too long, a failed status, an external and an internal entity, a DOCTYPE, a processing instruction, nesting, element count, size, an encrypted assertion, and **the wrapping family**: an evil assertion before or after the signed one, the signed one inside `Advice` of the evil one, inside `Extensions`, inside a signature `Object` next to an evil assertion with the same `ID`, a signed response with an extra unsigned assertion, the signature of one assertion copied into another (also with the reference changed), a duplicate `ID`, an assertion as the root. A mutation check (the assertion count removed) fails the corpus. Fuzz targets: `FuzzValidate` (nothing is accepted for another subject than the signed one) and `FuzzParseIdPMetadata`.

### Provider settings

A SAML provider is a row of the table of the identity providers, with the same slug as an OpenID Connect provider (`google` and `apple` stay reserved), in the same space of keys: the sign-in URL, `idp_hint`, the `idp` claim, the audit details, `identities.provider` and the user's linked accounts are as they are. Its type is `saml`. A tenant has at most 10 SAML providers, besides 10 OpenID Connect ones. The type is chosen when it is created and does not change.

| Setting | Rule |
|---|---|
| `metadata_url` or `metadata_xml` | one of the two. The URL is `https`, fetched with `internal/egress` (purpose `saml`: port 443, no redirects, no proxy, 256 KiB, 5 seconds, the same address rules as OpenID Connect, `outbound_allowed_hosts` for the exceptions). The XML is the document pasted. The document is parsed when the provider is saved, and what is kept is the entity id of the IdP, its single sign-on address (the HTTP-Redirect binding), its signing certificates (up to 5), `validUntil` and the time of the fetch. A federation document (`EntitiesDescriptor`), a metadata without a redirect binding or without a signing certificate, and a metadata that has expired are refused. The signature of the metadata document is not checked: the administrator vouches for the address or the text. |
| `entity_id` | the entity id of Tugra for this provider, which is the audience. Required. The panel proposes the address of the metadata endpoint. |
| `email_attribute`, `name_attribute`, `subject_attribute` | the names of the attributes that carry the address, the display name and the subject. The default for the address is the format `emailAddress` of the name identifier, then `email`, `mail`, `emailaddress` and the usual claim URIs of ADFS, Entra and the LDAP object identifier. The subject is the name identifier unless `subject_attribute` is set. A name identifier of the format `transient` is refused as a subject: it changes with every sign-in. |
| `enabled`, `allow_sign_up`, `allowed_domains`, `default_roles`, `button_label`, `link_by_email`, `email_trust` | as for a generic OpenID Connect provider (#328, #339). |

The issuer of the generic provider is the entity id of the IdP here: it is stored in `user_identities.issuer` when an identity is linked, a sign-in at a provider whose entity id is another one is refused (`issuer_changed`), and the API refuses to change it while people have identities there.

**The address is not verified by default.** A SAML response has no `email_verified`. With `email_trust: claim` (the default) the address of an assertion is never verified, so a response can sign in a person whose identity is linked already, and nothing else. `email_trust: allowed_domains` is the administrator saying that the identity provider is the authority for those domains; then a person with such an address can be linked (`link_by_email`, with its own rules) and created (`allow_sign_up`). The rules of the account takeover from #328 apply without change.

### The flow

- **Start** is the existing `GET <issuer>/login/social/<slug>?request=…&origin=…`, so the button, `idp_hint` and the account page need no new path. Tugra stores a one-time state with the id of the request (random, 128 bits), the binding cookie hash and the sealed request, then redirects to the single sign-on address of the IdP with `SAMLRequest` (deflated, base64, HTTP-Redirect) and `RelayState` set to the state. `ForceAuthn` is set when the request asks to sign in again. When the metadata is more than 12 hours old and has a URL, it is fetched again first, and the stored entity id must not change.
- **The assertion consumer service** is `POST <issuer>/login/saml/<slug>/acs` (`/t/<tenant>/login/saml/<slug>/acs`). It is a cross-site POST, so a cookie with `SameSite=Lax` does not come with it. It does what the callback of Apple does with `form_post`: **the first step uses the state, not the cookie**. It consumes the state named by `RelayState` (a value that is not a state is refused, and it is never a redirect: there is no open redirect through it), validates the response against the request id in the state, records the assertion id, resolves the user with the shared rules (`ResolveSocialPolicy`, `LinkIdentity` for the account page), and issues a ticket that holds the binding hash. **The second step**, the existing `continue` redirect (same site, so the cookie comes), checks the binding cookie against the ticket and only then signs the person in. Whoever posts a stolen response in another browser gets a ticket that nobody can use.
- The second factor, `amr` (`fed`) and `idp` (the slug) are as for the other providers. Linking on the account page uses the same flow in link mode.
- **IdP-initiated sign-in is not supported**, so there is no setting for it: it needs a response without a request to bind it to, which is what a login-CSRF attack uses. A response without `InResponseTo` is refused.
- Single logout is out of scope. Signing out of Tugra does not sign out of the IdP.

### Storage and the previous release

One expand-only migration: a `saml` flag and the settings above are added to `identity_providers` with defaults, the replay table `saml_assertions (tenant_id, provider, assertion_hash, expires_at)` is created (expired rows are deleted by the maintenance job that deletes expired one-time tokens), and the metadata and the signing certificates are stored as they are (public). The previous release does not read the columns and lists no SAML provider: its query for the sign-in page needs a client secret and an issuer that are empty for it. The private key that signs requests (the third step) is stored encrypted with the encryption key like the other secrets, and takes part in the key rotation.

### Metadata of Tugra, signed requests (third step)

`GET /t/<tenant>/saml/<slug>/metadata` is the metadata of Tugra as a service provider: entity id, the assertion consumer service with the POST binding and `WantAssertionsSigned`. The endpoint needs no login and holds nothing secret. It exists for a provider that is turned off too, because the identity provider is set up before it is turned on, and it does not say whether the provider is enabled. The API shows its address as `sp_metadata_url`.

**Signed requests are not built.** The issue lists them as optional. They need a key pair per provider, kept encrypted, with its re-encryption, the key check and the restore test, and a signature over the query of the redirect. Entra ID, AD FS, Okta and Keycloak accept unsigned requests by default, and the response is what carries the trust, so the first release has none. The metadata says `AuthnRequestsSigned="false"`. If an identity provider has to have signed requests, it is a follow-up with its own migration; the shape above (a `sign_requests` option, ECDSA P-256, the certificate in the metadata) still holds.

### Management API, file and panel

The routes of `/identity-providers/{provider}` take a slug; the body has `type: "saml"`. `POST /identity-providers/{provider}/test` fetches and parses the metadata again (SAML) and updates the stored data. The file has `type: saml`. The panel has a screen like the one of OpenID Connect, with the certificates (fingerprint and end date) and the SP data to give to the IdP. Audit: `idp.update` and `idp.test` as for the others, without secrets or addresses in the details; the sign-in events carry `via: social`, `idp: <slug>` and a reason that is one of the classes above (`signature_invalid`, `assertion_replayed`, …). Metrics: the label `provider` of the sign-in counters gets the value `saml`; the egress counter has the purpose `saml` already.

### Limits, in one place

Response 512 KiB, metadata 256 KiB, 20,000 elements, 64 levels, 5 certificates, 10 SAML providers for each tenant, assertion window 24 hours, 60 seconds of tolerance, name identifier 512 bytes, attribute value 2,048 bytes, metadata refresh after 12 hours, one request id for each start (ten minutes, like the state).

### What stays out

IdP-initiated sign-in, single logout, encrypted assertions, the artifact binding, the POST binding for the request, signed metadata of the IdP, federation documents, SAML as an identity provider for applications, and mapping of group attributes to roles (use `default_roles`).

## Passkeys (WebAuthn)

Status: built in two parts of #331: (a) registration, management, administrator removal; (b) sign in with a passkey and the passkey as a second factor. The guide for operators and users is [guides/passkeys.md](guides/passkeys.md).

**Library.** `github.com/go-webauthn/webauthn` (BSD-3-Clause). A registration or an assertion is CBOR (the attestation object, the COSE key, the authenticator data) and a signature over bytes that the browser and the authenticator build. Writing that parser by hand is a security bug waiting in a place where a mistake is an account takeover: the checks of the origin, the relying party hash, the flags, the challenge, the signature and the counter each have a long list of edge cases in the specification. The library is the one that most Go projects use, it has an active maintainer, and it is a library, not a framework: Tugra calls five functions of it. The price is its transitive packages (a CBOR decoder, `go-webauthn/x`, `golang-jwt`, `go-tpm`, `mapstructure`, `msgp`), all listed in `THIRD_PARTY_LICENSES.md`. Tugra turns the attestation formats that need no trust store off by asking for `none`, so the TPM and metadata code is parsed only if an authenticator sends it anyway; no FIDO metadata is fetched, so the library makes no outgoing request.

**Relying party.** One relying party ID for the installation: the host of `TUGRA_PUBLIC_URL`, lower case, without port. The only accepted origin is the scheme, host and port of that URL. Tenants are paths on the same host, so the relying party cannot separate them. The data model does: a credential row has `tenant_id`, every query names the tenant of the path, and the user handle that the authenticator keeps is the id of the user, which part (b) resolves in the tenant of the path only (a user handle of another tenant finds no user, and a credential of another tenant is not in the list that is checked). Each row records the `rp_id` it was made for. A change of the host changes the ID and every credential stops working, so the start is refused while a row has another `rp_id` than the current one, with a message that says which, and what to do: restore the host, or remove every passkey. A change of the scheme or the port keeps the ID.

**Registration.** On the account page, with the same proof as linking an account: the password, or a sign-in younger than 10 minutes for a user without one. `residentKey: preferred` (a discoverable credential if the authenticator can), `userVerification: preferred`, attestation `none`, the credentials that the user has are excluded. At most 10 per user, checked under the lock of the user row. A name of up to 60 characters (default `Passkey`). The state of the ceremony (challenge, user, expiry) is a one-time token for 5 minutes, bound to the user and replaced by a newer ceremony of the same user: it works once, on any replica. The record of the library (public key, flags, counter) is stored as JSON; the columns beside it are what Tugra reads and shows. No key material is shown by any answer, in the account page or the management API.

**The page script.** The built-in pages had no script and a policy of `default-src 'none'`. A passkey cannot be made without JavaScript, so one page type, `RenderWithPasskeyScript`, carries one constant script whose SHA-256 is in its `script-src`; no other page changes. The script has no request of its own (so no `connect-src`): it reads the options from a non-executed JSON element, asks the browser, writes the answer into a hidden field and submits the form, which carries the CSRF token of the session like every other form. The `Permissions-Policy` turns `publickey-credentials-create` and `-get` on for that page only. The options are JSON with `<`, `>`, `&` and the two line separators escaped, so that a name cannot end the element. The management side needs no script.

**What is deleted with the user.** A deleted user and an account that was never verified (cleaned when an identity is linked) lose their passkeys in the same transaction; a replica of the previous release deletes a user without them, which the maintenance task of the passkeys then cleans up.

**A sign-in method.** A passkey counts in `directory.RequireOtherSignInMethod` (`MethodPasskey`), so the last way to sign in cannot be removed: not by the user, and not by an administrator (`409 last_sign_in_method`). The check runs in the same transaction as the removal, under the lock of the user row.

**Sign-in ceremony.** `BeginLogin` (the user is not known: a discoverable credential) and `BeginAssertion` (the user is known: the second factor) store the state of the library as a one-time token of 5 minutes whose subject is `-` or the user id, so a ceremony of one kind or of another user cannot be finished as another. `Finish*` consumes it first (it works once, on any replica, and concurrent answers get exactly one winner), then parses the response, looks the credential up **in the tenant of the path** and requires an active user. The user handle that the authenticator keeps must equal the user id of that row; a credential or handle of another tenant is not found, and a handle of another user is refused. The library then checks origin, relying party hash, challenge, flags and signature; the checks of Tugra on the user are the ones the library cannot do. A mutation check shows that the library also rejects a wrong session user, so the check of Tugra is defence in depth.

**Sign counter.** The counter is read and written under `SELECT ... FOR UPDATE` of the passkey row. If the stored value or the new one is above 0 and the new one is not greater, the sign-in is **refused**, the passkey gets `clone_warning` (shown on the account page), a warning is logged and `passkey.sign_in` is audited with `reason: cloned`. A passkey that always reports 0 (synced passkeys do) is never refused for it. Refusing is stricter than the issue's minimum (log and notice) for a counter that really goes back, which a synced passkey does not produce; an administrator can remove the passkey. The cost is that a user whose real key was cloned and used is locked out of that passkey until it is removed; the password and other passkeys still work.

**Sign-in and the factors.** A passkey that checked the user (UV) is possession plus a check: `amr` is `["hwk"|"swk", "user", "mfa"]` and it is the whole sign-in, whatever the MFA policy says (`required` accepts it). One that did not check the user is one factor, `["hwk"|"swk"]`: if the user has a confirmed TOTP factor, or the policy is `required`, the second step follows (a code, not another passkey). `hwk` is a key that stays on a device, `swk` a synced one (the backup state flag). The `acr` claim is not changed. A user who has a passkey is asked for a second step after the password, like a user with an app: the passkey or a code. `amr` is then `["pwd", "hwk"|"swk", "user"?, "mfa"]`. One function (`signin.NextStep`) answers this for every path that takes a password, the admin panel and password changes included. A path that cannot run a passkey ceremony refuses; the account page accepts a second step of the last 10 minutes instead. A reset of the second factor removes passkeys as well as the authenticator app (#412).

**Rate limits.** `passkey_start` per client, address and tenant; `passkey_finish` per client and address. A ceremony is a row for 5 minutes, so a start limit is also the bound of the table.

**Browser pages.** The sign-in page has a second form with the button "Sign in with a passkey" (a POST with the CSRF token of the page), which shows the ceremony page, and the second step has "Use a passkey". Both reuse the one hashed script, in `get` mode. The conditional UI (autofill) is not used: a page that starts a ceremony on load would create a row for each visit.

## LDAP and Active Directory sign-in

Status: built (issue #330, epic #340). The guide is [ldap-sign-in.md](ldap-sign-in.md).

- **A library.** `github.com/go-ldap/ldap/v3` (MIT) speaks the protocol. Writing BER and the LDAP messages by hand is a source of bugs in the one place where a mistake means a bypass of the password check; the library is widely used and keeps to the standard library for TLS. It brings `go-asn1-ber` and `go-ntlmssp` (MIT) as dependencies. The dial, TLS and timeouts are Tugra's own: the connection comes from `internal/egress`, so the host guard, one name resolution and the metric are the same as for every other outgoing request.
- **One hook.** `signin.Authenticator` is where passwords are checked for every flow, so the directory is asked there and nowhere else. Changing a password stays local.
- **Own table.** The settings are one row per tenant in `ldap_settings`, not an entry of `identity_providers`: they have a bind account, a search and no redirect, and the provider registry stays untouched. `ldap` is a reserved provider key.
- **Subject, not `uid`.** The issue named `uid` as the identity attribute. A login can be renamed or reused, so the identity is the `subject_attribute` (`entryUUID` or `objectGUID`).
- **TLS is not optional.** `ldap://` always means StartTLS, and the certificate is always verified. The only exception is an installation flag for tests.
- **A fake server in the tests.** An in-process fake (`internal/ldapauth/ldaptest`) is used, because the CI runner has no LDAP service and the cases that matter (referrals, hangs, certificates, two entries) cannot be made on demand with a real one.
- **Not done.** Group sync to roles, password change in LDAP, declarative-config support, and the `idp` session claim for LDAP sign-ins.

## SAML identity provider

Status: decision for issue #334 (epic #340), step 1. **Recommendation: build it, narrowly, in two pull requests.** No code exists yet; this text is reviewed by a clean-context reviewer before any. If that review does not agree, nothing is built and the issue is closed with this text.

**Step 2a built** (data model, keys, management API, metadata; no sign-in yet). Where the build fixes what the review amendments left open:

- `clients.kind` (`oidc` or `saml`); every OAuth read of `clients` filters `kind = 'oidc'` in SQL, `GetClientAnyKind` is the one generic reader (management API), and `TestOnlyListedQueriesReadClients` fails on any other query or Go file that reads `clients`. A CHECK constraint keeps a SAML client free of grants, secrets, URIs and scopes.
- Rollback: a trigger on `clients` refuses `UPDATE` and `DELETE` of a `saml` row unless the transaction set `tugra.saml_write`, which only the SAML store does, so the previous release cannot change or delete one (it fails with a database error and the row stays). The `upgrade` job starts the previous binary on a database with a SAML client and tries `PUT` and `DELETE`. The declarative configuration never deletes, so there is no prune to guard.
- Signing keys: `saml_signing_keys` with states `prepared`, `active`, `retired` and partial unique indexes (one active, one prepared per tenant); first use is under an advisory lock. `prepare` publishes the next certificate at once (`publish_days`, 1 to 90, default 14, stored with the key); `activate` is refused until that time has passed. A retired key stays in the metadata for 30 days (publication only, one certificate signs). The maintenance task prepares the next key 90 days before the active one ends; signing with an ended certificate fails with `ErrCertExpired`. The metric is `tugra_saml_signing_cert_expiry_seconds`.
- Metadata of an application is read once, when an administrator creates or replaces the client; nothing refreshes it. The metadata of Tugra for an application is at `<issuer>/saml/<client>/idp-metadata` (the SP metadata of the social flow already uses `/saml/<provider>/metadata`).

**Step 2b built** (single sign-on, assertion signing, guides). Where the build fixes what the amendments left open:

- The request is served at `GET <issuer>/saml/<client>/sso`. A request is checked against the client as it is registered now: the `Issuer` is the entity id, a `Destination` (if given) is this address (required, with a signature, when the client requires signed requests), and the address of the response is one registered address, equal byte for byte, or the default one. Anything else gets an error page and an audit event, and nothing is posted. `RelayState` (at most 80 bytes) is posted back as it came and never logged; the id of the request is an NCName of at most 128 characters and is reflected in `InResponseTo`.
- The session rules are those of `/authorize`: a session is reused unless `ForceAuthn` is set, the second factor is needed and not yet done, or the suspicious sign-in check asks for a new one. A request that waits for the sign-in page is kept in the login store with the marker `saml_sso=1`; `main.go` routes the continuation (and a denial) to `samlidp` or to `/authorize` by that marker. `IsPassive` without a usable session gets `NoPassive`, a `RequestedAuthnContext` that `PasswordProtectedTransport` does not satisfy gets `NoAuthnContext`, and a `NameIDPolicy` with another format and no `AllowCreate` gets `InvalidNameIDPolicy`, all as a signed-less status response to the registered address.
- `required_roles`, the state of the user and the verified email (format `email`) are checked at every request, also when the request waited for the sign-in page. `saml_name_ids` records the name identifier of the format `email` at the first release; the record outlives the user (no foreign key to `users`), is unique per client, and a second account that would get the same address is refused (`name_id_conflict`) instead of being given the first person's identifier. The persistent format is the user id, the same for every application (see the guides for the correlation risk).
- The response is posted by a page with a script that submits the form (the script is allowed by hash in the content security policy, and `form-action` is limited to the registered origin) and a visible button as fallback. `SessionNotOnOrAfter` is now plus `session_seconds` of the client; `SessionIndex` is a hash of the session id and the client, never the session id.
- Deviations: a request without `Destination` is accepted unless signed requests are required (several service providers leave it out). The panel has a tab "SAML applications" in the settings (register from a metadata address, remove, signing certificates: prepare, start signing, drop); changing an application is done by the management API. Declarative configuration of `type: saml` clients is not part of this change.


Tugra here is the identity provider (IdP) of applications that speak SAML 2.0 only: older ERP and HR products, wikis, Grafana, Shibboleth service providers (SPs). The direction opposite to [SAML service provider](#saml-service-provider).

### Should Tugra do it at all

For: the goal of the project is single sign-on for off-the-shelf applications (the row "Integration" of the table at the top), and a part of those applications has no OpenID Connect. Without this, an installation needs a second product next to Tugra for them, and that product has its own users, which is the thing Tugra exists to avoid. The work reuses most of what #329 built.

Against: it is a second token format with its own signing key, and SAML has a bad record. That record is mostly on the **verifying** side (signature wrapping, parser differences). An IdP only **signs** what it builds and reads one small, unsigned message (the request). So the part that failed in other products is the part that Tugra does not need here, except for one optional check (below). The risks that remain are different and smaller: an assertion sent to a place that the SP did not register, an assertion for the wrong person, XML built from user text, and an expired certificate that takes every SP down at once.

**Attack surface, listed**

| Surface | Risk | Answer |
|---|---|---|
| The request (`SAMLRequest`, a deflated XML in a query) | parser bugs, decompression bomb, entity expansion, a request from anyone on the internet | `internal/saml` pre-scan (no DTD, no entity, depth and element limits), inflate with a size limit (64 KiB), a new fuzz target |
| SP-supplied URLs (ACS in the request, metadata URL) | open redirect and assertion theft; SSRF | **the ACS comes only from the registered SP**: a request may name an ACS URL, and it is used only if it equals a registered one byte for byte; otherwise the registered default is used or the request is refused. Metadata URLs go through `internal/egress` (#341), purpose `saml`, as for the SP side |
| Building the assertion | XML injection through a name or an attribute | the document is built with an element tree (`beevik/etree`, already a dependency), never by joining strings; a test puts `<`, `]]>`, comment markers and a closing tag in every field |
| Signing | wrong element signed, weak algorithm | `goxmldsig` signing context, exclusive canonicalization, RSA-SHA-256 only, the signature over the assertion by `ID` reference; a test verifies every output with a second code path (the verifier of #329) and `xmlsec1` is used once by hand for the guide |
| The signing key | theft; expiry | encrypted with the encryption key, in the rotation and the key check; see below |
| Who may sign in to which SP | every user reaches every SP | per-SP roles check (below) |
| The browser POST page | script and CSP | below |

**Cost to keep.** About 2,500 lines and two tables, no new dependency (the code below uses `goxmldsig` and `etree`, both in `go.mod` since #329). Recurring cost: SP quirks (each product reads SAML a little differently, and every report is a support item), a certificate with an end date that someone has to watch, and the two guides. We keep this small by refusing options: no encryption, no logout, no artifact, no per-SP custom XML. A request for an option is a new decision, not a setting.

### Library

No new library. Signing uses `goxmldsig` (`SigningContext`, the same module that verifies in #329). The structures of the request are read with `encoding/xml` into small types of our own, after the pre-scan of `internal/saml` (`scan.go`); `gosaml2/types` is used only where its structs already fit. `crewjam/saml` is not taken for the reasons in the SP decision (more surface, advisories on signed content), and it would bring a second way to do everything that `internal/saml` already does. Reused from #329: the pre-scan and its limits, `internal/egress` and the metadata fetcher, the certificate parsing, the test corpus style, and the in-repo SAML test identity. The counterpart of the round trip tests is a real SP library: `gosaml2` as an SP (it is the code that Tugra's own SP side uses, so it is also a check that the two halves of Tugra agree; an independent check is `xmlsec1` and the two real guides).

### Bindings and profile

- **Web Browser SSO, SP-initiated.** The SP sends `AuthnRequest` with the **HTTP-Redirect** binding to `<issuer>/saml/<sp>/sso` (`/t/<tenant>/saml/<sp>/sso`, the same issuer rule as the other endpoints); Tugra answers with a `Response` through the **HTTP-POST** binding to the registered assertion consumer service (ACS). The SP has to be registered first, and the path carries its slug, so a request for an unknown SP is refused before the XML is read.
- **No** artifact binding, **no** POST binding for the request, **no** single logout (signing out of Tugra does not sign out of the SPs; it is written in the guide, the session lifetime is the control), **no** encrypted assertions (the assertion goes through the browser of the user over TLS to a registered address; encryption is a follow-up with its own decision), **no** SP metadata signature check (as on the SP side: the administrator vouches for the file).
- **IdP-initiated sign-in is not in the first release.** An unsolicited assertion has no request to bind it to, and the SP has to accept a response without `InResponseTo`, which is the setting that login-CSRF attacks use. Some SPs (portals) only work that way. If an operator needs it, it is a per-SP flag, off by default, with a start URL that needs a signed-in session and a fixed `RelayState` from the registration, as a follow-up. It is not a reason to refuse the rest.
- **The page that posts the response** must submit a form to another origin. The built-in pages have `default-src 'none'`. It reuses the one hashed script of the passkey page (an auto-submit of the form, with a visible button inside `<noscript>`), and the CSP of that page gets `form-action` with the origin of the ACS (and nothing else), because browsers apply it to redirects after the POST too. The answer has `Cache-Control: no-store`.
- **Signed requests.** Optional per SP: if the SP registered a signing certificate and `require_signed_requests` is on, the signature of the **redirect binding** is checked. That signature is over the raw query string (`SAMLRequest`, `RelayState`, `SigAlg`) with RSA-SHA-256, so it needs no XML canonicalization and has none of the wrapping problems. Off by default, because the ACS is exact-match anyway and most SPs do not sign.

### The client model

An SP is a **client of kind `saml`** in the `clients` table of its tenant, as the issue asks, so it has the id, name, `disabled` flag, audit and declarative file support of every client, and it is deleted with the tenant. Not everything in `clients` fits, so:

- `clients` gets a column `kind text NOT NULL DEFAULT 'oidc'` (`oidc` or `saml`; expand-only). A `saml` client has no grants (`grants` is empty, which the existing check allows), is not public, has no secret, no redirect URI and no roles of its own (`client_roles`, the management audience), so it can never get a token. Every path that reads a client for OAuth (authorize, token, introspection, revocation, the management API token check) refuses `kind <> 'oidc'`; a test lists every such path.
- A second table, `saml_clients (tenant_id, client_id, entity_id, acs_urls, default_acs, name_id_format, signing …, attribute_map, required_roles, require_signed_requests, certificates, metadata_url, metadata_fetched_at)`, one row per `saml` client. `entity_id` is unique per tenant. The settings stay out of `clients` so the OpenID Connect queries are not changed.
- **The previous release** lists a `saml` client as a client with no grants and no secret, which it cannot use to sign in or to get a token; it knows nothing of the second table. The step-2 pull request has to prove that with the `upgrade` job and a test on the old queries.
- Registration is by the **metadata URL** (fetched through egress, 256 KiB, 5 seconds) or **pasted metadata XML**, or by hand (entity id and ACS list). The metadata is read for: entity id, ACS elements with the POST binding (other bindings are ignored, and a metadata with none is refused), the signing certificate for signed requests, and `NameIDFormat`. A federation document is refused. Every ACS URL must be `https` (`http` only for `localhost` and `127.0.0.1` when an installation flag for tests is on), without fragment or user info, at most 5 per SP. There are at most 50 SAML clients for each tenant.
- Management API, declarative file (`type: saml` clients, ownership and lock as for the others) and a panel screen that shows the data the SP needs.

### Signing key and rotation

**A separate key and certificate per tenant, not the realm keys.** The realm keys (`internal/keys`) are RSA, so they could sign. We do not use them because their lifecycle is the opposite of what a SAML SP needs: they are rotated by a system administrator and a replaced key is **deleted after 24 hours**, because JWT verifiers follow the JWKS. A SAML SP usually has the certificate **pinned by hand** (pasted or imported once from the metadata) and nobody refreshes it for months. A rotation that takes effect in a day would sign every application out of the IdP. They also have no X.509 certificate with a subject and end date, and SAML metadata wants one.

- RSA 2048, SHA-256, one self-signed certificate (subject `CN=Tugra SAML <tenant>`, 5 years). RSA because older SPs do not read ECDSA; the SP side of Tugra uses ECDSA P-256 for its own requests, and a later switch is possible without a change of the model because the algorithm is in the metadata.
- Stored encrypted with the encryption key in the table `saml_signing_keys (tenant_id, id, certificate, private_key, active, not_after, created_at)`; it takes part in the re-encryption task, the key check at startup and the backup and restore test, like the SMTP password and the realm keys. No endpoint returns the private key.
- **The metadata of Tugra lists the active certificate and the next one.** A rotation is two steps by a system administrator or the tenant administrator: *prepare* (a new key is made and published in the metadata, not used), then *activate* (it signs from then on, the old one stays published for 30 days). The panel and the metadata show the end date of each certificate. The operator gives the new certificate to every SP in the time between the two steps; an SP that follows the metadata URL (most do not) gets it alone. A certificate that ends in 60 days sets a metric (`tugra_saml_signing_cert_expiry_seconds`) and shows a warning in the panel; **an expired certificate is not used to sign silently: sign-in to SPs of that tenant fails with an error that names the cause**, because an SP rejects it anyway and the log should say why.
- The key is generated on first use of the first SAML client of a tenant, not at tenant creation, so a tenant that does not use SAML has none.

### NameID and attributes

- **NameID.** Per SP, `persistent` (the default) or `emailAddress`. `persistent` is the user id: opaque, stable, never reused, and it does not change when a person changes their address. It is the same value for every SP of a tenant (not pairwise; all of them belong to one organization, and a pairwise value would make support harder for no gain). `emailAddress` is offered because many older applications match accounts by address; it requires a **verified** address, and a user without one cannot sign in to that SP (`email_not_verified`, shown on the page), because a changed or reused address at the SP is an account takeover there. `transient` and `unspecified` are not offered. A request that asks for another format than the registered one gets the registered one if the request says `AllowCreate` or no format, and an error `InvalidNameIDPolicy` otherwise.
- **Attributes are released only if the SP has a mapping.** The default is the NameID and nothing else. A mapping is a list (at most 20) of `{source, name, friendly_name, format}`: the source is `email`, `email_verified`, `name`, `username`, `roles` (the role ids of the user, multi-valued), or `metadata.<key>`; `format` is `basic` or `uri`. Values are strings, cut at 2,048 bytes; a missing source gives no attribute (never an empty one). The attribute **name** is chosen by the operator: SPs differ (`mail`, `email`, the ADFS claim URIs, LDAP OIDs), and a table of products would be ours to keep. The guides give the exact names for Grafana and Shibboleth.
- **Who may sign in.** The tenant decides who is a user; the SP can restrict further with `required_roles` (a list: the user needs any one of them). Empty means every active user of the tenant. A user that is disabled or locked does not get an assertion, and the request is checked at the SSO endpoint, not only at registration.
- **The assertion.** Issuer is the entity id of Tugra for that tenant (`<issuer>/saml/metadata`), audience is the entity id of the SP, `InResponseTo` the request, `Recipient` and `Destination` the ACS that is used, validity 5 minutes from now with `NotBefore` 1 minute earlier, `SessionNotOnOrAfter` the end of the SSO session, `AuthnInstant` the time of the sign-in. `AuthnContextClassRef` is always `PasswordProtectedTransport`: Tugra does not announce a second factor to the SP (the tenant policy enforces it), and the guide says so. `RequestedAuthnContext` that Tugra cannot satisfy gets `NoAuthnContext`. The assertion is signed (the default); `sign: response | both` is per SP for the SPs that need it.

### Session and sign-in

Shared with SSO, no new session store: the SSO endpoint needs the same browser session of the tenant that the OpenID Connect authorize endpoint uses. Without one the person is sent to the sign-in page and back (the request is kept as a one-time state, with the same lifetime and replacement rules as an authorize request, so a stolen state link does not sign in another browser: it is tied to the session binding cookie like the other flows). `ForceAuthn` makes Tugra ask for the password again, `IsPassive` with no session returns `NoPassive`. Rate limits (`saml_sso` per client address and tenant), audit events `saml.sso` (success; SP slug, no name or address) and `saml.sso_failed` (a reason class: `unknown_sp`, `bad_request`, `acs_mismatch`, `not_allowed`, `email_not_verified`, `certificate_expired`, `signature_invalid`) with rows in `docs/audit.md`, a metric for each, and `clients` for a disabled SP answer as an unknown one.

### Limits

Request 64 KiB after inflate (the query 16 KiB before), metadata 256 KiB, 20,000 elements, 64 levels, 5 ACS per SP, 50 SAML clients for each tenant, 20 mapped attributes, value 2,048 bytes, assertion validity 5 minutes, certificate 5 years, rollover overlap 30 days, a state for 10 minutes.

### Tests (what step 2 must have)

Failing test first, with real PostgreSQL: round trip against `gosaml2` as the SP (signature, audience, recipient, destination, `InResponseTo`, time window, both signing modes, the rotation with two certificates); **negative**: ACS not registered, ACS in the request that differs by a character, a request for another SP's slug, a disabled SP, a disabled user, a user without the required role, an unverified address with `emailAddress`, an expired certificate, a request with a DOCTYPE, a deflate bomb, nesting, a replayed state; **XML injection** in every released field; a signed-request check that fails with a changed query; fuzz targets on the request parsing and on the SP metadata parsing (listed in `ci.yml`); a mutation check on the ACS equality (removed, the corpus fails); a test that every OAuth path refuses a `saml` client; the `upgrade` job with the new column. One real guide each for Grafana (SAML) and a Shibboleth SP test, run by hand once with the notes kept in the guide.

### Plan if it is built

Step 2a: the data model, the signing key and rotation, SP registration (API, file, panel), the metadata endpoint. Step 2b: the SSO endpoint, the request parser, the assertion and the POST page, audit, metrics, the two guides, the interoperability tests. Each part has its own migration (expand-only) and its own review.

### Recommendation

**Build it**, with the limits above: SP-initiated only, redirect request and POST response, no logout, no encryption, no IdP-initiated sign-in in the first release, a separate certificate with a 30-day overlap, minimal attribute release. The danger of SAML is on the side that Tugra does not implement (verifying someone else's signature), and the part that it does implement is small, reuses code that is already tested, and has no new dependency. The reasons to stop instead: the review finds that the separate certificate and its rotation cost more than the value (then the answer is to point operators at a SAML broker in front of Tugra and document it), or the number of SAML-only applications among the users of Tugra is too small to justify two tables and a guide for each product.
