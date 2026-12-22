# Decisions

Status: the decisions below are in force for the 0.x releases. Last updated 2026-12-21.

| Decision | Choice | Reason |
|---|---|---|
| Language | Go backend, TypeScript web, one binary | low footprint, simple deployment |
| Admin panel | React single-page app in TypeScript, built with Vite, embedded in the binary, with a server-side session | see [Admin panel](#admin-panel) |
| Database | external PostgreSQL only | one dependency to operate |
| Redis | deferred | tokens are verified without Tugra; add it only if load tests show a need |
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
| UI and docs language | English only | global project; no i18n library yet |
| Repository | single repository, Helm chart published as OCI | UI and API change together |
| CI | GitHub Actions, SonarCloud | public contributions, no private infrastructure |
| License | Apache-2.0 for the whole repository | no doubt about what a user may do, and no company policy that bans the license |
| Contributions | DCO sign-off, no CLA; the `dco` CI job checks every commit of a pull request | trust over relicensing rights |
| Releases | release-please from Conventional Commits; a maintainer merges the release pull request; the image goes to `ghcr.io/tugrahq/tugra` for amd64 and arm64 | the commit history is the change log, and a release is one reviewed merge |
| Versions | 0.x until a security review is done (OpenID Connect is in); only the latest release gets security fixes; 0.x may change the API, token claims and configuration, announced in the release notes. From 1.0 [docs/versioning.md](versioning.md) applies: semantic versioning of what it lists, deprecation for two minor releases and six months, migrations that only add, support for the latest minor version | the API is not stable yet, and saying so is honest |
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

Decided in [#151](https://github.com/tugrahq/tugra/issues/151). The app, its build and its sign-in exist; the screens are not built yet.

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

## Account lockout by address

A lock of 5 attempts for each account lets anybody who knows a login keep its owner out for ever, with one request every 15 minutes from anywhere. The counters are now of two kinds:

- **Per account and address** (an IPv4 address or an IPv6 /64): 5 attempts in 15 minutes. This is the old limit, so a single source is not allowed one guess more than before.
- **Per account, over all addresses:** 50 attempts in 15 minutes, 10 times as many. One address cannot reach it before the first limit stops it, so it takes about 10 addresses. Its lock is skipped by an address that signed in to the account with a right password in the last 30 days (a marker row without attempts, written only after the password was checked, kept 30 days). Such an address still has its own 5 attempts.

Why 10: a person mistypes a few times a day, so 5 for one place is plenty; a number near it would let a few addresses lock an account. Fifty is 4,800 guesses a day for the account, which is nothing for a password of the length that Tugra requires, and the limit of the address and of the realm come first for a bot that has to hide in one place. What is lost is the old bound of 5 guesses in all for an attacker with many addresses. The price of the marker is that a user who signs in from a new address while somebody guesses against the account sees a `429` for up to 15 minutes. Nothing else tells the real user from the attacker without a device cookie, which a sign-in from a new browser does not have.


Phase 2 added these. Details are in [tokens.md](tokens.md).

- A browser sign-in makes one single sign-on session. The client sessions started from it point to it; `sid` stays the id of the client session.
- The system realm has no authorization endpoint, sign-in pages or email flows.
- `request`, `request_uri` and `registration` are refused, and discovery says so. `claims` and `acr_values` are ignored, as OpenID Connect makes them voluntary. Discovery says `claims_parameter_supported` is `false`, and there is no `acr` claim.
- There is no consent screen, because an administrator registers every client. `prompt=consent` asks for nothing.
- The built-in pages cannot be framed, so `prompt=none` in a hidden frame does not work. CORS is limited to the origins of the redirect URIs of the client.
- Cookies and every link in redirects and emails come from `TUGRA_PUBLIC_URL`, never from the request.
- A refresh issues a new ID token without a `nonce`. `argocd login --sso` needs it.
- Sign-out is RP-initiated logout only. Back-channel logout comes later.
- A password reset link also goes to an unverified address, see [Password reset](tokens.md#password-reset).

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

In addition: CodeQL runs on every pull request, on `main` and every week. Fuzz tests cover the parsers of untrusted input (the configuration file and its references, the JSON bodies of the sign-in and management APIs, password input, token verification in the example backend, and the parameters of the authorization, sign-in and sign-out endpoints), and run for 20 seconds each on every pull request. Still to come: a security review before `v1.0`.

### Conformance results

`scripts/conformance/run.sh` runs the OpenID Foundation conformance suite (release-v5.3.5) against Tugra built from the checkout, every night in CI. Run of 2026-12-21:

| Plan | Result |
|---|---|
| Config OP | passed |
| Basic OP, 35 tests | 22 passed, 5 warnings, 4 to review, 4 skipped, none failed |

This is not a certification, and nothing was sent to the certification service. What did not pass, all of it listed in `scripts/conformance/expected.json`:

| Test | Result | Reason |
|---|---|---|
| `oidcc-ensure-request-with-acr-values-succeeds` | warning | `acr_values` is ignored, so the ID token has no `acr` claim |
| `oidcc-claims-essential` | warning | `claims` is ignored, so `name` is not returned without the `profile` scope |
| `oidcc-scope-profile` | warning | no profile claims beyond `name` and `preferred_username` |
| `oidcc-scope-email`, `oidcc-alternate-happy-flow` | warning | the ID token holds the email claims too, on purpose: applications read them there |
| `oidcc-scope-address`, `-phone`, `-all` | skipped | the scopes `address` and `phone` are not supported |
| `oidcc-unsigned-request-object-supported-correctly-or-rejected-as-unsupported` | skipped | request objects are refused, which is allowed |
| `oidcc-prompt-login`, `oidcc-max-age-1` | review | a person looks at the screenshot of the second sign-in page |
| `oidcc-ensure-registered-redirect-uri`, `oidcc-ensure-request-object-with-redirect-uri` | review | a person looks at the screenshot of the error page |

The first run failed one more test, `oidcc-refresh-token`: it sends `prompt=consent` to ask for `offline_access`, and repeats the scope in the refresh request. Tugra refused both and now accepts both. `acr_values` and `claims` were refused too, and two tests failed; they are ignored now. `prompt`, `max_age` and single sign-on are covered by the suite; that UserInfo refuses the token of an ended session by `TestUserInfoStopsWhenTheSignInEnds` and `TestTwoReplicas`.
