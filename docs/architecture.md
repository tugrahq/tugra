# Architecture

## Components

```
                       +---------------------------+
 your backend  ------> |  Tugra (single binary)    |
 OIDC apps     ------> |  - HTTP API               | ----> PostgreSQL (yours)
 browsers      ------> |  - OAuth 2.0 / OIDC       | ----> SMTP server (yours)
                       |  - sign-in pages, panel   |
                       +---------------------------+
```

- **Backend:** Go.
- **Web:** the sign-in pages are Go templates. The admin panel is a React app in TypeScript. Both are embedded in the binary.
- **Database:** an external PostgreSQL. It is the only required dependency.
- **Distribution:** binary, container image, Helm chart ([charts/tugra](../charts/tugra/README.md)).

There is one authentication core. The built-in pages use separate browser endpoints of that core, bound to a pending sign-in request and protected against CSRF, because a browser cannot hold a client secret.

OAuth 2.0, OpenID Connect and cryptography are built on maintained libraries, not written from scratch.

## Browser pages

The built-in pages (the admin panel is not one of them) are server-rendered HTML, with no JavaScript and nothing loaded from other hosts. Every page sends `Content-Security-Policy` (only its own inline style and, for a tenant with a logo, images in the page itself; no framing), `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Permissions-Policy` (every browser feature off), `Cross-Origin-Resource-Policy: same-origin` and `Cache-Control: no-store`. They send no `Cross-Origin-Opener-Policy` on purpose: an application that opens the sign-in in a popup must keep its `window.opener`, and every value but `unsafe-none` cuts it for good (checked in Chromium).

- A form carries a CSRF token, a keyed hash of the pending request that the form belongs to. A POST is also refused unless the browser says `Sec-Fetch-Site: same-origin`; a browser that does not send that header must send `Origin` equal to the origin of `TUGRA_PUBLIC_URL`. A request that shows neither is refused.
- An error page never redirects, so a request with an untrusted URL is shown, not followed.
- The sign-in page checks the password with the same code, limits and lockout as the direct API: see [Sign-in page](tokens.md#sign-in-page).
- A tenant can put its own title and logo on the pages, see [Branding](tokens.md#branding).
- Tenants have these pages. The system realm has none: its administrators are managed through the management API.

## Admin panel

Part of `v1.0`: the app, its build, its sign-in and the screens for users, sessions, invitations, roles, permissions, clients, tenants, settings and SMTP, and the audit log. The reasons are in [decisions.md](decisions.md#admin-panel).

- A React single-page app in TypeScript, built with Vite and embedded with `go:embed`. Nothing is read from disk or other hosts at run time. The source is in `web/`, the Go package that embeds and serves it is `internal/panel`.
- It is served at `/admin/`, which does not overlap `/t/`, `/system`, `/api/v1/` or `/metrics`. A file that the build made is sent as it is; a path without a file extension is a screen of the app and gets the start page; every other path is 404. Only `GET` and `HEAD` are answered. `TUGRA_PANEL_ENABLED=false` removes the path.
- The built assets are not committed: the `Dockerfile` and CI build them. A plain `go build` needs no Node and gives a binary with a placeholder in place of the panel: `/admin/` then says that the panel was not built, and the log warns at startup.
- The binary signs the administrator in and keeps the session on the server, in the table `panel_sessions`. The browser holds only a random id in an `HttpOnly`, `Secure`, `SameSite=Strict` cookie, never a token. Only a hash of the id is stored.
- The system realm signs in at `/admin/`. A tenant's user signs in at `/admin/t/<tenant>` and needs at least one `tugra:` permission. The sign-in has the limits, the lockout and the second factor (also the set-up when the policy is `required`) of the other sign-ins.
- The panel changes data only through the management API, which accepts the session cookie when a request has no `Authorization` header. The realm of the session decides what is allowed, as the realm of a token does, and the permission and escalation rules apply. A request that changes something needs a per-session CSRF token in the `X-CSRF-Token` header and must come from the public origin. CORS stays closed. See [management-api.md](management-api.md#the-admin-panel-session).
- A session ends at sign-out, a password change or reset, a reset of the second factor, a suspension, a deletion, the loss of the last `tugra:` permission, 30 minutes without a request, or 8 hours after the sign-in. A maintenance task ends the old ones, records `panel.session_end` once for each, and deletes ended sessions after 30 days.
- The Users screens (`/admin/users`, `/admin/users/invitations`, `/admin/users/<id>`) use the management API only, so its permission and escalation rules apply. Hidden or disabled buttons are for comfort; the server decides, and its answers (`escalation`, `system_only`, `managed_by_configuration`, `smtp_not_configured`, `rate_limited`, `busy`) are shown as plain sentences. A tenant user sees their own tenant; a system administrator picks a tenant (`?tenant=<id>`) or the system realm. User values are shown as text, a password is not kept after the request, and deleting a user, resetting a second factor, suspending a user, ending all sessions and revoking an invitation ask for a confirmation.
- The Roles screens (`/admin/roles`, `?view=permissions`, `/admin/roles/<id>`) and the Clients screens (`/admin/clients`, `/admin/clients/<id>`) use the management API only, with the same rules. A role or client that the configuration file owns (`locked`) is read-only with a one-line reason. The panel reads `GET /me` and the roles and clients of the tenant to hide what the caller cannot do (a role with a `tugra:` permission the caller lacks, a client with `management_api`, a `login_url` or a role of a `login_client`), and still shows the server's `escalation` and `system_only` answers if a change is refused. A new client secret is shown once, in a read-only field, held in the page only and dropped when the page is left; the API does not list secrets, so the panel offers the two slots. Redirect URIs and other values are text, never links. Deleting a role, permission, client or secret asks for a confirmation that says what it takes away.
- The Settings screens (`/admin/settings`, `?view=smtp`, and for a system administrator `?view=tenants`) use the management API only, with the same rules. The settings of a tenant (a system administrator picks one with `?tenant=<id>`, or `system` for the system realm) are stacked sections: token metadata claims, page title and logo, lifetimes, the MFA policy and, for a system administrator, rotating the signing key. A change reads the settings again and puts the new value on top of them before the replacing `PUT`, so it changes no other setting and keeps a change that somebody else made a moment ago. Settings that the configuration file owns (`locked`) are read-only with a reason. A change of the MFA policy asks for a confirmation, and `required` explains that users without a second factor can only enrol at their next sign-in and links the [rollout note](installation.md#turn-on-mfa). The logo is checked (PNG or JPEG by its first bytes, 32 KiB, 1024 by 1024 pixels) and shown only as the source of an `<img>` after a strict check of its data URL, never as markup. The email server screen never receives the SMTP password: it is typed in, sent once and not kept. An empty field keeps the stored password only while host, port, security and username stay as they are, and the screen says so. The test message shows the reason that the server gives (`address_not_allowed`, `sender_not_allowed`, `connection_failed`, `tls_failed`, `authentication_failed`, `message_rejected`, or the rate limit). Rotating a key and removing the email server ask for a confirmation. The tenants screen lists and creates tenants; the API has no tenant deletion.
- The Audit log screen (`/admin/audit-log`) reads `GET /api/v1/tenants/{tenant}/audit-events` only, newest first, 50 at a time with "Load more". It needs `tugra:audit:read`: without it the menu entry is hidden and the page says so in one line. The filters time range, action and outcome are on the page, actor id, target type and target id behind "More filters". They are in the address (`from`, `to`, `action`, `outcome`, `actor_id`, `target_type`, `target_id`, and `tenant` for a system administrator), so a link keeps them, and a value in the address that is not valid is left out and named. An event opens in place and shows its times with the time zone, ids, actor, target and the details as indented JSON text. Every value, the details included, is text, never markup. A user, role or client id links to its screen, except for a delete event and for an actor of another realm. There is no export.
- It is the one page of Tugra that needs JavaScript. Its `Content-Security-Policy` allows scripts, styles, images, fonts and requests only from Tugra itself, never inline, and nothing else (`default-src 'none'`, no framing, `base-uri 'none'`). The one addition is `data:` for images, because a tenant's logo is a data URI that the settings screen shows and previews. It sends the other headers of the built-in pages too: `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `X-Content-Type-Options: nosniff`, `Permissions-Policy`, `Cross-Origin-Resource-Policy: same-origin` and, because no application opens the panel in a popup, `Cross-Origin-Opener-Policy: same-origin`. Every other answer of Tugra has the `Permissions-Policy` and `same-origin` resource policy too; the discovery document, the keys, the token and the userinfo endpoint say `Cross-Origin-Resource-Policy: cross-origin` where an application of another origin may read them (CORS decides which origins; the resource policy only concerns loads without CORS). The start page is `no-store`; the files below `assets/` have a hash of their content in the name and are cached for a year.

## Tenants

A tenant is an isolated space. Users, roles, permissions, clients, settings, sessions and signing keys belong to exactly one tenant.

- A user belongs to one tenant. The same email address in two tenants means two separate accounts.
- Each tenant has its own token issuer (`<public-url>/t/<tenant-id>`) and signing keys.
- The tenant `id` is permanent because it is part of the issuer URL.

## The system realm

System administrators and system clients are not members of any tenant. They live in a system realm with its own issuer (`<public-url>/system`) and signing keys. `system` is a reserved tenant `id`.

- There can be several system administrators. The last active one cannot be removed or suspended.
- Their MFA policy is `system.settings.mfa`.

## Access levels

| Who | Identity | Can access |
|---|---|---|
| System administrator | an account in the system realm | all tenants and instance settings |
| System client | `client_id` and secret, used for automation | the same, through the API |
| Tenant client | `client_id` and secret, used by an application backend | its own tenant, limited by its roles |
| Tenant user | email or username, and password | their own account, plus tenant management if a role grants it |

System credentials are never given to tenant applications or customers.

## Users

- Signs in with an email address or a username. At least one is required.
- Both are stored normalized (Unicode NFKC, lower case) and are unique within the tenant. A username cannot contain `@`, so it can never collide with an email address.
- Has a display `name`.
- Passwords have at least 8 characters, 12 for system administrators, and at most 1024 bytes. A user created without a password is invited. An administrator can [invite a person by email](tokens.md#invitations), who then chooses the password.
- A user with an email address can [reset the password](tokens.md#password-reset) by email. A user without one cannot; an administrator resets it.
- Lifecycle: invited, active, suspended, deleted. Deleting removes personal data and frees the email and username. The user ID is never reused.
- Carries a free-form `metadata` JSON object for application-specific fields. Only administrators and clients with `tugra:users:write` can write it, never the users themselves, because applications may trust it.

## Authorization

- Permissions are tenant-level strings, for example `invoice:read`.
- Roles group permissions. A role may have no permissions.
- A permission name uses lower case letters, digits and `_.:-`, up to 128 characters, and is not `.` or `..` (a path cannot carry them). A role `id` uses lower case letters, digits and inner `_.-`, up to 64 characters.
- Deleting a permission or a role also removes it from the roles and users that had it.
- Users and confidential clients are assigned roles. Public clients cannot have roles.
- The `tugra:` prefix is reserved for Tugra's own management permissions.

| Permission | Allows |
|---|---|
| `tugra:users:read` / `write` | users, their metadata, role assignments, sessions, MFA reset |
| `tugra:roles:read` / `write` | roles and permissions |
| `tugra:clients:read` / `write` | clients |
| `tugra:settings:read` / `write` | tenant settings; reading and testing email delivery and sign-in sources. Changing those [needs every `tugra:` permission](management-api.md#settings-that-need-every-permission) |
| `tugra:audit:read` | the audit log |
| `tugra:scim:read` / `write` | the [SCIM](guides/scim.md) endpoint of the tenant, and nothing else |

Escalation rules:

- A role that holds a `tugra:` permission you do not hold, before or after the change, cannot be created, changed, deleted, assigned or removed by you.
- You cannot manage a user or client that holds a `tugra:` permission you do not hold.
- A client that has access to the management API, or a role that holds a `tugra:` permission, can be changed only by a system administrator or the configuration file. The same holds for a client with `login_url` (see [tokens.md](tokens.md#openid-connect)): it hands the sign-in of its users to another application. Only the configuration file or a system administrator can set, change or remove a `login_url`, and delete or change the secrets of a client that has one. The client named as `login_client` is protected the same way. A tenant administrator can still read both.
- The settings of SMTP, LDAP and identity providers can be changed only by a caller who holds every `tugra:` permission, or by the configuration file: they can take over any user.
- Application permissions (without the prefix) can be assigned freely by anyone allowed to manage roles.

## Management API

The management API accepts only access tokens issued for the audience `tugra`. The [admin panel](#admin-panel), once built, is the one exception: it uses its own server-side session.

- A client may request that audience only if it has `management_api: true`. Tokens for other audiences never carry `tugra:` permissions, so an application that receives a user's token cannot manage Tugra with it.
- Tugra checks permissions against the current database state, not only the token claims. A token of a client that was disabled or lost `management_api` is refused at once, the client's own token and the token of a user who signed in through it alike. So is the token of a user whose session ended or who is no longer active.
- A token for the `tugra` audience has exactly one audience and carries only `tugra:` permissions. A token for any other audience carries none.
- System administrators and system clients hold every permission without roles, and reach every tenant. Everyone else reaches their own tenant only.
- A user gets a management token by signing in with `"audience": "tugra"`, and it comes without a refresh token: sign in again when it expires.

## Managing users from your own application

Your application can build its own user and role screens in two ways:

1. **As the application:** the backend requests a token with `client_credentials` and calls the management API. Your application decides who may use the screen.
2. **As the signed-in user:** the backend, using a client with `management_api: true`, obtains a token for the `tugra` audience for that user. Tugra checks the user's `tugra:` permissions, and the audit log shows the person.

## Security

- Passwords are hashed with argon2id.
- Client secrets are stored hashed. A client can have two active secrets, so they can be rotated without downtime. A secret has at least 32 characters and must be random, for example from `openssl rand -base64 32`.
- Secrets that must be read back, such as SMTP passwords, signing keys and TOTP secrets, are encrypted with `TUGRA_ENCRYPTION_KEY`. Each ciphertext records an id of the key that encrypted it, so a wrong or changed key is detected. Tugra checks it at startup and stops before it listens, see [Backup, restore and a lost encryption key](guides/backup-and-restore.md#a-key-that-does-not-fit). The key can be rotated: `TUGRA_ENCRYPTION_KEY` encrypts, every configured key decrypts, and stored values are re-encrypted in the background. See [Rotating the encryption key](installation.md#rotating-the-encryption-key).
- Signing keys are per tenant. A system administrator rotates them through the management API, and a replaced key is deleted after 24 hours. See [tokens.md](tokens.md#verifying-access-tokens).
- A link of an email holds its token in the query. Opening it moves the token into a short-lived cookie of that page and redirects to the address without it, before anything is shown. The token is used up by a POST only.
- Emails wait in a queue table. The payload, with the address and links that hold live tokens, is encrypted with `TUGRA_ENCRYPTION_KEY`. A row is deleted when its message is sent, given up or expired, and with the access of its user. Every link starts with `TUGRA_PUBLIC_URL`.
- Rate limiting and temporary lockout protect sign-in. Their state is kept in PostgreSQL and shared by all replicas. Every kind of attempt (a purpose, such as sign-in or a password reset request) has its own counters and limits, per account, email address, IP address and tenant, so one purpose cannot lock out another.
- Links and codes that work once (email verification, password reset, invitations) are one-time tokens: at least 256 random bits, stored as a hash, bound to a purpose, a tenant and a subject, with an expiry. Using one is a single atomic database update, so it works once also across replicas. Changing the email address of a user or deleting the user ends the user's unused tokens. The maintenance task deletes expired and used ones.
- Authorization codes are not one-time tokens, because a used code has to stay for a while: a second use of it is told apart from an unknown code, and ends the session that the first use started. They have their own table. A code is 256 random bits, stored as a hash, lives for one minute and is consumed by one atomic database update. The row also records the client session that its use started, so that a second use ends it. The maintenance task deletes unused codes when they expire, and used ones a day after.
- Multi-factor authentication (TOTP) applies to the whole system. Each tenant, and the system realm, sets it to off, optional or required.
- Sign-ins, permission changes and administrator actions are written to the audit log. [Audit events](audit.md) lists what is recorded. Events are kept without limit unless the operator sets `TUGRA_AUDIT_RETENTION_DAYS`; then the maintenance task deletes the older ones in small batches.

## Operations

- Database migrations run at startup under a lock. Startup waits up to 30 seconds for the database, then fails.
- `/healthz`, `/readyz` and Prometheus `/metrics` endpoints. [Installation guide](installation.md#metrics) lists the metrics. They share the public port, and `/metrics` has no authentication: block it in the reverse proxy, see [Exposure](installation.md#exposure).
- Structured JSON logs.

### Bootstrap settings

| Variable | Purpose |
|---|---|
| `TUGRA_DATABASE_URL` | PostgreSQL connection |
| `TUGRA_PUBLIC_URL` | External URL, used in token issuers, and for the `Secure` flag of cookies and every link that Tugra sends. Never taken from the request or the `Host` header |
| `TUGRA_AUDIT_RETENTION_DAYS` | Days that [audit events](audit.md#retention) are kept, from 30 to 36500, for all tenants. Unset keeps them without limit |
| `TUGRA_TRUSTED_PROXIES` | Reverse proxies whose `X-Forwarded-For` header is believed: comma separated CIDR ranges or addresses. Empty by default, see [Client IP address](installation.md#client-ip-address) |
| `TUGRA_OUTBOUND_ALLOWED_HOSTS` | Hosts that Tugra may contact although they are on a private network: comma separated host names, `host:port`, addresses or CIDR ranges. Empty by default. Environment only, see [Outgoing requests](installation.md#outgoing-requests) |
| `TUGRA_OUTBOUND_ALLOW_LOOPBACK_HTTP` | `true` lets outgoing requests go to loopback addresses over plain `http`. For tests and local development only, off by default, logged at startup |
| `TUGRA_ENCRYPTION_KEY` | Encrypts stored secrets: 32 random bytes in base64 (`openssl rand -base64 32`) |
| `TUGRA_ENCRYPTION_DECRYPT_KEYS` | Further keys that only decrypt, separated by commas. Empty by default, used to [rotate the key](installation.md#rotating-the-encryption-key) |
| `TUGRA_PANEL_ENABLED` | `false` turns the [admin panel](#admin-panel) at `/admin/` off, for an installation that uses only the API. On by default |
| `TUGRA_LISTEN_ADDR` | Address to listen on, `:8080` by default |
| `TUGRA_CONFIG` | Path to the YAML file (optional) |
| `TUGRA_ADMIN_EMAIL` / `TUGRA_ADMIN_USERNAME` | Initial administrator |
| `TUGRA_ADMIN_PASSWORD` | At least 12 characters. Used only when the administrator is first created |

Changing `TUGRA_PUBLIC_URL` changes every issuer and breaks existing integrations.
