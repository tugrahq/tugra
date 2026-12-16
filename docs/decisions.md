# Decisions

Status: design stage. Last updated 2026-12-16.

| Decision | Choice | Reason |
|---|---|---|
| Language | Go backend, TypeScript web, one binary | low footprint, simple deployment |
| Database | external PostgreSQL only | one dependency to operate |
| Redis | deferred | tokens are verified without Tugra; add it only if load tests show a need |
| Tenancy | one user belongs to one tenant | clear isolation, simple model |
| Authorization | tenant-level RBAC, permissions optional on roles | matches how applications are built |
| Predefined roles and templates | none | they differ per project and domain |
| Login identifier | email or username | on-premise users may have no email |
| Custom user fields | `metadata` JSON | avoids a second user table in applications |
| Integration | direct API and OpenID Connect | own UI for your apps, SSO for off-the-shelf apps |
| Sign-in page | minimal, optional, replaceable | no theme system to maintain |
| Permission checks | claims in the access token | no call to Tugra per request |
| Machine access | `client_credentials` | standard; no separate API key system |
| Declarative config | ownership and lock, never delete | protects data created at runtime |
| SDKs | HTTP API first | works from every language |
| HTTP and data access | standard `net/http`, `pgx` with `sqlc`, `goose` migrations, no ORM | few dependencies, explicit SQL |
| UI and docs language | English only | global project; no i18n library yet |
| Repository | single repository, Helm chart published as OCI | UI and API change together |
| CI | GitHub Actions, SonarCloud | public contributions, no private infrastructure |
| License | AGPL-3.0-or-later; `examples/` and future SDKs Apache-2.0 | changes stay open; users' applications stay unaffected |
| Contributions | DCO sign-off, no CLA | trust over relicensing rights |
| Dependency updates | Renovate (Mend hosted), all updates merge automatically when checks pass, after three days | stay current without manual work; the delay guards against bad releases |

## Further decisions

- Application permissions can be assigned by anyone who manages roles. The "you cannot grant what you do not hold" rule covers only `tugra:` permissions, otherwise a user manager could not create custom roles.
- System clients exist for automation, such as creating tenants from code.
- A tenant-level SMTP block overrides the system one.
- A system administrator who has lost their MFA device is reset from the command line. A tenant user is reset by someone with `tugra:users:write`.
- System administrators and system clients live in a system realm with its own issuer and keys.
- The management API accepts only tokens for the `tugra` audience, and only clients with `management_api: true` can request them.
- Access tokens follow RFC 9068.
- Each client lists its grants. `direct_sign_in` is off unless enabled.
- Only a system administrator or the configuration file can change a client that has `login_url` or management access.
- Taking over an existing object from the file needs `adopt: true`.
- Released clients keep working; `disabled: true` cuts access.
- License identifier: `AGPL-3.0-or-later`.

- The GitHub organization is `tugrahq`; the Go module path is `github.com/tugrahq/tugra`.

## Open items

- OpenID Connect library. `zitadel/oidc` is the first candidate. It is evaluated in Phase 1, before tokens are built, because changing the token design later is expensive.
