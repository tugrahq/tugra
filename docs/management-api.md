# Management API

The management API manages tenants, settings, SMTP settings, the SMS webhook, identity providers (Google, Apple and generic OpenID Connect), users, roles, permissions and clients over HTTP and JSON. It is served below `/api/v1`. [openapi.json](openapi.json) describes every endpoint, and CI fails if it differs from the code: it is generated from the route table and the request and response types.

## Calling it

Send an access token for the audience `tugra` in the `Authorization: Bearer` header. How to get one, and what the permissions mean, is in [architecture.md](architecture.md#management-api) and [tokens.md](tokens.md#audience).

- A token issued by a tenant manages that tenant: `/api/v1/tenants/{tenant}/...`. Using it for another tenant is `401`.
- A token issued by the system realm manages every tenant, `/api/v1/tenants/system/...` (the system administrators), and the instance: `GET` and `POST /api/v1/tenants`. Rotating a signing key is system-only: a tenant token gets `403` with `system_only` for it, even with every permission.
- Each endpoint needs one permission, listed in the document as `x-tugra-permission`. Reading needs a `:read` permission, changing needs the `:write` one.

## The admin panel session

The admin panel signs in with `/api/v1/panel/...` and then calls this API with a session cookie instead of a token. This is the only exception to "tokens only". The cookie works when the request has no `Authorization` header, and only while the panel is on (`TUGRA_PANEL_ENABLED`). A request with the header is judged by the token alone, whatever cookie comes with it.

- The realm of the session decides what is allowed, exactly as the realm of a token does: a tenant's administrator reaches that tenant only and gets `403 insufficient_permission` for another; a system administrator reaches every tenant and the instance. The permissions are read from the database at each request, so the rules for escalation and for system-only calls apply unchanged. The audit events of a change made this way have `panel: true` in their details.
- A request whose session is unknown, ended, idle for 30 minutes, older than 8 hours, or of a user who lost access gets `401 invalid_session`, and the cookie is cleared.
- A request that changes something (any method but `GET` and `HEAD`) needs the header `X-CSRF-Token` with the token of the session, and must come from the panel's own origin. `403 csrf_failed` is the answer when the token is missing or wrong, when the browser says (`Sec-Fetch-Site`) that the request comes from another site, or, if the browser says nothing, when `Origin` is not the public URL. A read needs no token, but is refused when it comes from another site. CORS stays closed: no answer carries `Access-Control-*` headers.
- The token is returned by the sign-in and by `GET /api/v1/panel/session`. It belongs to one session and one realm.

The panel endpoints, all `no-store` and all JSON:

| Method and path | What it does |
|---|---|
| `POST /api/v1/panel/sign-in` | Body `{"realm", "login", "password"}`. An empty `realm` is the system realm. The user must be in the system realm or hold at least one `tugra:` permission. A wrong login, a wrong password, an unknown realm and a missing right all give `401 invalid_credentials`. Limits and lockout are those of the [direct API](tokens.md#sign-in-page): `429 too_many_attempts` with `Retry-After`. The answer is `{"status": "authenticated", "realm", "name", "login", "csrf_token", "expires_at", "ends_at"}` and a `Set-Cookie`, or `{"status": "mfa_required" \| "mfa_enrollment_required", "challenge", "expires_in"}` and no cookie. |
| `POST /api/v1/panel/sign-in/mfa` | Body `{"realm", "challenge", "code"}`, or `{"realm", "challenge", "passkey": {"ceremony", "credential"}}`. A right answer gives the session. A wrong code gives `401 invalid_code`, a wrong passkey `401 invalid_passkey`; a challenge that is unknown, used, expired or for another realm gives `400 invalid_challenge`. |
| `POST /api/v1/panel/sign-in/mfa/passkey` | Body `{"realm", "challenge"}` of an `mfa_required` answer that has `"passkey": true`. Returns `{"ceremony", "options", "expires_in"}` for `navigator.credentials.get()`. `mfa_required` also has `"code": true` if the user has an authenticator app. |
| `POST /api/v1/panel/sign-in/mfa/enrol-code` | Body `{"realm", "challenge"}` of an `mfa_enrollment_required` answer. Sends the [enrolment code](tokens.md#setting-up-the-first-factor-under-required) to the verified address of the user and answers `204`, `409 enrolment_code_unavailable` (no verified address, no email server, or the system realm) or `429 too_many_attempts`. |
| `POST /api/v1/panel/sign-in/mfa/enroll` | Body `{"realm", "challenge", "enrolment_code"}` for a user whose policy is `required` and who has no factor. The answer to the password has `"proof": "enrolment_code"`; without a right code this answers `401 enrolment_code_required` or `401 invalid_enrolment_code`, and sets nothing up. Returns `secret`, `uri` and `qr` (`size` and SVG path data `path`, so the page needs no image). |
| `POST /api/v1/panel/sign-in/mfa/confirm` | Body `{"realm", "challenge", "code"}`, after `enroll` proved the enrolment code. A right code turns the factor on and gives the session. `409 mfa_already_enrolled` and `409 mfa_not_enrolled` say the state changed. |
| `GET /api/v1/panel/session` | The session of the cookie, with its `csrf_token`, or `401 invalid_session`. |
| `DELETE /api/v1/panel/session` | Signs out. Needs the token. `204`, also when there was no session. |

Sign-in requests have no session yet, so they must come from the panel's origin and be `application/json`. A new session id is made at every sign-in, and the session that came with the request is ended.

## Conventions

- Bodies are JSON with `Content-Type: application/json`, at most 64 KiB. Unknown fields are refused, so a misspelled field fails instead of being ignored.
- `PUT` replaces the object. Send every field you want to keep.
- Lists return `{"items": [...], "next": "..."}` in a stable order. Send `next` as `after` to get the next page. `limit` is 1 to 500, 100 by default.
- Errors are `{"error": "code", "error_description": "..."}`. Codes: `invalid_request` (400), `invalid_token` (401), `insufficient_permission`, `escalation` and `system_only` (403), `not_found` (404), `conflict` (409), `managed_by_configuration` (409), `smtp_not_configured` (409), `smtp_failed` (422), `rate_limited` (429), `last_administrator` (409, the last active system administrator cannot be suspended or deleted), `last_sign_in_method` (409, the last way a user can sign in cannot be unlinked), `busy` (503) and `server_error` (500). A `server_error` says nothing more. The details are in the log. `busy` means that too many changes wait for the same tenant, and this one gave up after 15 seconds, or (on every endpoint, as `{"error":"busy"}`) that the request waited for its turn until its time of 25 seconds ended, because more requests came than the process can serve (see [resilience](resilience.md)). It carries a `Retry-After` header. The change was not made, so it is safe to send it again after the wait.
- Responses carry `Cache-Control: no-store`.
- A deleted user does not exist for the API. Deleting a user removes personal data and ends their sessions.
- A secret is returned once, when it is added. Tugra keeps only its hash.

## Escalation

The rules of [architecture.md](architecture.md#authorization) apply to every endpoint. A refused change is `403` with `escalation`, or with `system_only` when only a system administrator may make it. Changes that depend on what they read, such as assigning a role, take turns per tenant across all replicas, so two administrators cannot together do what neither may do alone.

## Settings that need every permission

The settings of email delivery and of external sign-in sources decide where passwords and password reset links go, and who answers for a sign-in. Whoever changes them can take over any user. So `PUT` and `DELETE` of [SMTP](#smtp), [LDAP](#ldap) and [identity providers](#identity-providers) (Google, Apple, Microsoft, GitHub, OpenID Connect and SAML) need `tugra:settings:write` **and every other `tugra:` permission**; anything less is `403 escalation`. Reading and testing keep their permission. A system caller holds everything, and the [configuration file](declarative-config.md) is not affected. The SMS webhook is for the system realm only. `GET /me` says in `every_permission` whether the caller qualifies, and the admin panel shows these settings read only to others. A change is told to the administrators of the tenant by [security notice](tokens.md#security-notices).

**Upgrading.** A role that holds `tugra:settings:write` alone could change these settings before. Give its holders the other `tugra:` permissions, or let another administrator make the change.

## Clients and OpenID Connect

A client has `redirect_uris`, `post_logout_redirect_uris`, `scopes`, `login_url`, `login_client`, `backchannel_logout_uri`, `backchannel_logout_session_required` and `require_consent` ([Consent](tokens.md#consent)). The rules are in [tokens.md](tokens.md#client-capabilities). `pkce_required` is read-only. Because `PUT` replaces the client, omitting a list empties it. Setting, changing or removing `login_url` is `403` with `system_only` for a tenant token, and so is any change of a client that has one, or of a client named as `login_client`, such as deleting it or adding a secret.

## Consents of a user

`GET /api/v1/tenants/{tenant}/users/{user}/consents` lists the applications that a user [consented](tokens.md#consent) to, with `client_id`, `client_name`, `scopes`, `granted_at` and `updated_at`. It needs `tugra:users:read`.

`DELETE .../consents/{client}` revokes one and ends the sessions of the user at that client, so its refresh tokens stop working. It needs `tugra:users:write`, follows the [escalation](#escalation) rules for users and answers `204`, or `404` without a consent.

## User sessions

`GET /api/v1/tenants/{tenant}/users/{user}/sessions` lists the open sessions of a user, in id order and in pages. It needs `tugra:users:read`. A session has one of two types:

- `sso`: a single sign-on session of a browser, made by the built-in sign-in page.
- `client`: the session of a client. `client_id` names the client. `sso_session_id` is set if it came from a browser sign-in, and is absent for a sign-in through the direct API.

Each entry has `created_at`, `last_used_at`, `auth_time` (when the user signed in) and `expires_at`. A client uses its session when it refreshes. `expires_at` is when the session stops working unless it is used before. A session that has ended, or can no longer be refreshed, is not listed. A client session without `offline_access` expires with its sign-in at the latest. One with `offline_access` is limited by the refresh token lifetimes only, so it can stay in the list after its sign-in is gone, and its `sso_session_id` then names a session that is not listed and cannot be ended: end the client session, or every session of the user. No token or cookie is ever returned.

`DELETE .../sessions/{session}` ends one session and `DELETE .../sessions` ends every session of the user. Both need `tugra:users:write` and follow the [escalation](#escalation) rules for users. Ending an `sso` session ends its client sessions, and their refresh tokens stop working. Ending only a client session leaves the browser signed in, so the client can get a new session without a password. To sign the browser out, end the `sso` session. A session that is not an open session of that user is `404`.

Access tokens that are already issued stay valid until they expire, at most 10 minutes. UserInfo and the management API refuse them at once.

## Email verification

A user has `email_verified` in every answer that describes them. Changing the email address sets it to `false`. It cannot be set with `POST` or `PUT` on the user. Both calls below need `tugra:users:write`, follow the [escalation](#escalation) rules for users and answer `204`. See [Email verification](tokens.md#email-verification) for the link.

- `POST /api/v1/tenants/{tenant}/users/{user}/email-verification` sends the user a link. It answers `204` when the message is queued, not when it is delivered. It answers `409 conflict` if the address is already verified or the user cannot get email (no address, suspended), `409 smtp_not_configured` without SMTP settings, `429 rate_limited` with `Retry-After` over the limit, and `400` for the tenant `system`.
- `PUT /api/v1/tenants/{tenant}/users/{user}/email-verified` marks the address as verified without a message. It answers `409 conflict` for a user without an email address.

## Invitations

An [invitation](tokens.md#invitations) is an invited user with a link that still works. Reading needs `tugra:users:read`, the rest `tugra:users:write`.

- `POST /api/v1/tenants/{tenant}/invitations` with `{"email": "...", "name": "...", "roles": ["..."], "expires_in_seconds": 3600}` creates an invited user with the roles and sends the link. All but `email` is optional. It answers `204` with no body, whether it sent something or not: for an address that already belongs to a user who is not invited, nothing happens, so the answer does not tell whether there is one. Find the user in the list or with the users endpoints. For a user who is invited already, the roles are added and a new link is sent.
- You can only invite with roles that you could [assign](#escalation) yourself. For an invited user who holds `tugra:` permissions that you do not, nothing happens.
- `GET .../invitations` lists the invitations whose link still works, with `user_id`, `email`, `name`, `roles`, `created_at` and `expires_at`. An expired one is not listed; the user stays `invited`.
- `POST .../invitations/{user}/resend` sends an invited user a new link with the lifetime of the tenant setting and ends the older ones. It answers `409 conflict` for a user who is not invited or has no email address.
- `DELETE .../invitations/{user}` revokes the link and drops messages of the user that still wait. The user stays `invited`, with the roles; delete the user with `DELETE .../users/{user}` to remove them. It answers `404` if there is no invitation.

`POST` and `resend` answer `409 smtp_not_configured` without SMTP settings, `429 rate_limited` with `Retry-After` over the limit, and `400` for the tenant `system`.

The tenant setting `invitation_ttl_seconds` (300 to 2592000, 7 days if left out) is how long a link works.

## Phone numbers and the SMS webhook

`PUT` and `DELETE /api/v1/tenants/{tenant}/users/{user}/phone` set and remove the phone number of a user (`tugra:users:write`). A new number is not verified. `POST .../users/{user}/phone/verification` sends the user a code (`409 sms_not_configured` without a webhook, `429 rate_limited` over the limits, `409 conflict` if the number is verified). `GET` of a user shows `phone_number` and `phone_number_verified`. `GET`, `PUT` and `DELETE /api/v1/tenants/system/sms` read, replace and remove the webhook of the installation, and `POST .../sms/test` sends one test message. They need a system administrator and `tugra:settings:read` or `write`. See [Phone verification by text message](guides/sms.md).

## SMTP

`GET`, `PUT` and `DELETE /api/v1/tenants/{tenant}/smtp` read, replace and remove the SMTP settings of a tenant. Reading needs `tugra:settings:read`, the others `tugra:settings:write`, and replacing and removing need [every permission](#settings-that-need-every-permission). The tenant `system` holds the server of every tenant that has none, so only a system administrator can reach it. A tenant without its own settings answers `404`.

- The password is write only. A response has `password_set` instead.
- A `PUT` without `password` keeps the stored one only if `host`, `port`, `security` and `username` stay the same. Otherwise send it again, so that nobody can have a stored password sent to another server. An empty `username` removes the password.
- `security` is `starttls` (default) or `tls`. `port` is 587, or 465 for `tls`, if left out.
- A token of a tenant cannot name a private, loopback, link-local or other non-public address. Tugra checks the setting, and again each time it connects: it resolves the name once, refuses it if any address is not public, and connects to an address it checked. Settings written by a system administrator or the configuration file are not limited.
- If the system settings list `allowed_sender_domains`, a token of a tenant can only set a `from` address of one of them (not of a subdomain). Tugra also checks this when it sends, with the current list.
- Settings that the configuration file defines have `locked: true` and answer `409 managed_by_configuration` to a change.

`POST .../smtp/test` with `{"to": "..."}` sends one test message to that address, with the settings that apply to the tenant. It answers `204` when the server accepted the message. It answers `409 smtp_not_configured` if there are no settings, `422 smtp_failed` if it was not sent, and `429 rate_limited` with `Retry-After`. The limits are 5 calls of one caller in 15 minutes, 3 to one address in an hour and 20 in one tenant in an hour. The `error_description` of `smtp_failed` names the step, never the answer of the server: `address_not_allowed`, `sender_not_allowed`, `connection_failed`, `tls_failed`, `authentication_failed` or `message_rejected`.

### LDAP

`GET`, `PUT` and `DELETE /api/v1/tenants/{tenant}/ldap` read, replace and remove the LDAP or Active Directory settings of a tenant, and `POST .../ldap/test` checks them. Reading needs `tugra:settings:read`, the others `tugra:settings:write`, and replacing and removing need [every permission](#settings-that-need-every-permission). A tenant without settings answers `404`, and so does the tenant `system`. The bind password is write only: the answer has `bind_password_set` and never the password. The test answers `{"ok": true}` or `{"ok": false, "error": class}` and never a message, a name or an address; it is limited like the identity provider test. The guide is [LDAP sign-in](ldap-sign-in.md).

`GET` and `POST /api/v1/tenants/{tenant}/saml-clients` and `GET`, `PUT` and `DELETE .../saml-clients/{client}` manage the applications that sign in with SAML 2.0, with Tugra as their identity provider (clients of `kind: saml`). They need `tugra:clients:read` or `tugra:clients:write`; the tenant `system` has none. A client is made from `metadata_url` (fetched once, now, through the egress rules), from pasted `metadata_xml`, or by hand with `entity_id`, `acs_urls` (https, at most 5, POST binding) and `default_acs`; metadata and by-hand fields are not mixed. A certificate with an RSA key under 2048 bits is `400`; in metadata such a certificate is left out, and metadata that has no other signing certificate is refused. Nothing reads the metadata again by itself, so a change of the entity id or an address is always a `PUT` by an administrator, and the audit event `saml_client.update` counts the addresses added and removed. `required_roles` are role ids and are checked at every sign-in. The answer has `idp_entity_id`, `idp_sso_url` and `idp_metadata_url`, which the application needs. A SAML client is not an OAuth client: `PUT`, `DELETE` and the secret routes of `/clients/{client}` answer `404` for it, `GET /clients` lists it with `kind: saml`, and it has no grants, secrets, redirect URIs or scopes.

`GET .../saml-signing-keys` lists the signing certificates of a tenant (the first SAML client makes the first one, RSA 2048, valid 5 years). `POST .../saml-signing-keys/prepare` (body `{"publish_days": 1-90}`, default 14) makes the next key and publishes it in the metadata at once; only the active key signs. `POST .../saml-signing-keys/activate` refuses with `400` until the prepared key has been published for `publish_days`, so that applications that pinned the certificate have time to take the new one. `DELETE .../saml-signing-keys/prepared` drops a prepared key. A retired key stays in the metadata for 30 days. Tugra prepares the next key by itself 90 days before the active one ends, and a signing request with an ended certificate fails with an error that names the cause. These routes need `tugra:settings:read` or `tugra:settings:write`.

The reason is specific on purpose, because an administrator of a tenant has no access to the log of the server and needs to know whether the host, the TLS setup or the login is wrong. The price is that the test works as a very slow probe of the ports of public hosts: from `connection_failed`, `tls_failed` and `authentication_failed` a tenant administrator can tell whether a TCP port of a public host is open and speaks SMTP. This is accepted, because the calls are limited (5 per caller in 15 minutes, 20 per tenant in an hour), addresses in private, loopback and link-local ranges are refused with `address_not_allowed` before any connection, and the answer never contains what the server said. An operator who does not accept it puts the mail settings of the tenants into the [configuration file](declarative-config.md#smtp), where tenants cannot change them.

## Identity providers

A tenant can offer "Sign in with Google", Apple, Microsoft and GitHub, and up to 10 generic OpenID Connect providers (Microsoft Entra ID, Okta, Keycloak and others). The settings are the credentials of the application of the tenant at the provider. The design of the generic provider is in [decisions.md](decisions.md#generic-openid-connect-provider). The guide for operators, with the steps at Google and Apple, is [social-login.md](social-login.md). The design is in [decisions.md](decisions.md#sign-in-with-google-and-apple).

| Call | Permission | What it does |
|---|---|---|
| `GET /api/v1/tenants/{tenant}/identity-providers` | `tugra:settings:read` | `{"items": [...]}`: the providers that have settings, in the order of their keys. Not paged: there are 12 at most. |
| `GET .../identity-providers/{provider}` | `tugra:settings:read` | The settings of the provider. `404` if there are none. |
| `PUT .../identity-providers/{provider}` | [every permission](#settings-that-need-every-permission) | Creates or replaces them. Answers like the `GET`. |
| `POST .../identity-providers/{provider}/test` | `tugra:settings:write` | Generic and SAML providers: fetches the discovery document and the keys of the stored issuer (OpenID Connect), or the metadata at the stored address (SAML), and says whether they are usable. See below. |
| `DELETE .../identity-providers/{provider}` | [every permission](#settings-that-need-every-permission) | Removes them: `204`, or `404` if there are none. |

`provider` is the key of the provider: `google`, `apple`, `microsoft`, `github`, or the slug of a generic provider (3 to 32 lower case letters, digits and hyphens, a letter first, no `--`, and not `google`, `apple`, `microsoft`, `github`, `oidc`, `social`, `callback` or `test`), else `404`. A tenant has at most 10 generic providers. The tenant `system` has no providers, because it has no authorization endpoint: every call for it answers `404`. A tenant token reaches its own tenant only.

The body of a `PUT`:

| Field | For | |
|---|---|---|
| `enabled` | both | Whether the provider is offered. `false` if left out. A provider that is not complete is never offered. |
| `client_id` | both | The client id of Google, or the Services ID of Apple. Printable ASCII without spaces, at most 255 characters. |
| `allow_sign_up` | both | Whether a person who has no account may sign in with the provider and so get one. `false` if left out, see [Sign-up](decisions.md#sign-up-and-the-default-of-allow_sign_up). |
| `additional_client_ids` | both | Optional list of at most 10 more audiences that an ID token of the [native sign-in](social-login.md#native-apps-sign-in-with-an-id-token) may name: the Android and iOS client ids at Google, the bundle id of the iOS app at Apple. Same format as `client_id`, no duplicates, none equal to `client_id`. The answer always has the list, empty if none. The browser flow ignores it. |
| `default_roles` | both | Optional list of at most 20 role ids that a user gets when a sign-in with the provider creates it, and no other user. Each role has to exist (`400` otherwise), and the caller has to be allowed to assign it (`403` `escalation` for a role with a `tugra:` permission that the caller lacks). See [Sign-up](social-login.md#sign-up). |
| `allowed_domains` | both | Optional list of at most 50 domains in lower case. With a list only a verified address of one of them may sign in, and at Google the `hd` claim has to be in it too. See [Allowed domains](social-login.md#allowed-domains). |
| `client_secret` | Google, generic | Write only. |
| `issuer` | generic | Required. The issuer URL: https, no query, fragment, user info or trailing slash, at most 512 bytes. The multi-tenant issuers of Microsoft (`common`, `organizations`, `consumers`) and any template are refused (`400`): use `https://login.microsoftonline.com/<tenant id>/v2.0`. A host that Tugra may not call (a private address, `localhost`, a port other than 443) is refused too unless the operator allows it with `TUGRA_OUTBOUND_ALLOWED_HOSTS`. It cannot change while people have identities at the provider (`409`); create a provider with another slug. |
| `scopes` | generic | Optional list of at most 10 scopes to ask for besides `openid`, `email` and `profile`. |
| `button_label` | generic | Optional text of the button on the sign-in page, at most 40 characters. The slug if left out. |
| `link_by_email` | generic | `false` if left out. When `true`, a new identity is linked to the existing user that has the verified address. It needs `allowed_domains` (`400`). A user who holds a `tugra:` permission is never linked this way. |
| `email_trust` | generic | `claim` (default): the address counts as verified when the ID token says `email_verified` (or, for Microsoft, `xms_edov`). `allowed_domains`: any address of `allowed_domains` counts as verified, which then has to be set; for a provider that sends no such claim. |
| `type` | generic, SAML | `oidc` (default for a slug) or `saml`. A provider keeps its type. |
| `metadata_url`, `metadata_xml` | SAML | One of them is required. `metadata_url` is fetched with the [egress rules](decisions.md#outgoing-requests-to-administrator-urls) when the provider is saved, before a sign-in when it is older than 12 hours, and by `POST .../test`. `metadata_xml` is a pasted `EntityDescriptor` of at most 256 KiB; it is read and not kept. The entity id, the single sign-on address and the signing certificates come from it (up to 5). A certificate with an RSA key under 2048 bits is left out, and a document with no other signing certificate is refused. |
| `client_id` | SAML | The entity id of Tugra at this provider, which the identity provider has to expect as the audience. It is set by you, for example the address of the metadata of the provider. |
| `email_attribute`, `name_attribute`, `subject_attribute` | SAML | Optional names of the attributes to read. The subject is the NameID if left out (a transient NameID is refused). Printable, at most 255 characters. |
| `team_id`, `key_id` | Apple | Letters and digits, at most 64. |
| `private_key` | Apple | Write only: the `.p8` file, a PKCS#8 PEM of an EC P-256 key. It is checked when it is saved, and the error says only that it is not valid. |

The answer has `provider`, `type` (`google`, `apple`, `microsoft`, `github`, `oidc` or `saml`), `enabled`, `client_id`, `allow_sign_up`, `default_roles` and `allowed_domains` (always lists), `team_id` and `key_id` (Apple), `microsoft_tenant` (Microsoft: `common`, `organizations`, `consumers` or a directory id; `common` and `organizations` need `allowed_domains`), `notification_url` (Apple: the address to enter at Apple for the [server-to-server notifications](social-login.md#apple-notifications)), `issuer`, `scopes`, `button_label`, `link_by_email` and `email_trust` (generic), `client_secret_set` and `private_key_set`, `locked` and `redirect_uri`. A SAML provider has no secret and no redirect address; it shows `issuer` (the entity id of the identity provider), `metadata_url`, `metadata_fetched_at`, `metadata_valid_until`, `sso_url`, `certificates` (a list of `fingerprint` and `not_after`), the attribute names and `acs_url` (the address to give the identity provider) and `sp_metadata_url` (the public metadata of Tugra, which the identity provider can import). A tenant has at most 10 SAML providers. A secret is never returned, logged or put into an audit event. `redirect_uri` is read only. It is `<public url>/t/<tenant>/login/social/<provider>/callback`, built from `TUGRA_PUBLIC_URL`, and is the address to register at Google (authorized redirect URI) or Apple (return URL).

- A `PUT` without the secret keeps the stored one only if `client_id` stays the same, and for Apple `team_id` and `key_id` too. Otherwise send it again, so that nobody can have a stored secret sent to an application of their choice. This is the rule of the [SMTP](#smtp) password. `400 invalid_request` says which secret is missing.
- Google takes no `team_id`, `key_id` or `private_key`, Apple takes no `client_secret`, and only a generic provider takes the settings marked generic.
- The endpoints of a generic provider are not settings: they come from its discovery document. Every request to it goes through the egress rules ([decisions.md](decisions.md#outgoing-requests-to-administrator-urls)).
- A `PUT` without the secret keeps the stored one only if `client_id` and, for a generic provider, `issuer` stay the same.
- Providers that the configuration file defines have `locked: true` and answer `409 managed_by_configuration` to a change ([file](declarative-config.md#identity-providers)).
- Every `PUT` and `DELETE` is the audit event `idp.update`.
- `POST .../test` answers `200` with `{"ok": true}`, or `{"ok": false, "error": "<class>"}` where the class is `blocked_address`, `blocked_scheme` (the egress rules or `TUGRA_OUTBOUND_ALLOWED_HOSTS` do not allow the address), `too_large`, `timeout`, `unreachable`, `bad_response` (not a valid document, another issuer, no usable keys) or `weak_key` (SAML: no signing certificate with an RSA key of 2048 bits or more). It never returns a status, a body or an address of the server, because a tenant administrator could otherwise use it to look at the network of the installation. It tests the stored issuer, never an address in the request. It answers `400` for Google and Apple, `404` for a provider without settings, and `429 rate_limited` after 20 calls of one caller in 15 minutes or 60 in a tenant in an hour. It is the audit event `idp.test`.

### Linked identities

An identity is the account of a person at a provider, linked to a user. It is linked when the person signs in, never by a call of this API.

- `GET /api/v1/tenants/{tenant}/users/{user}/identities` (`tugra:users:read`) answers `{"items": [...]}`, oldest first. An item has `id`, `provider`, `email` (the address that the provider gave at the last sign-in, for information; absent if none), `created_at` and `last_sign_in_at`. The subject of the provider is not shown. `404` for a user that does not exist or is deleted.
- `DELETE .../users/{user}/identities/{identity}` (`tugra:users:write`) unlinks it and answers `204`. It follows the rule of the other changes of a user: a user who holds a `tugra:` permission that the caller lacks answers `403 escalation`. It answers `409 last_sign_in_method` if it is the last way the user can sign in: no password and no other identity. It does not end sessions: use the [session endpoints](#user-sessions) for that. The audit event is `identity.unlink`, with the provider.

### Passkeys

A user adds a passkey on the account page, never through the API. See [Passkeys](guides/passkeys.md).

- `GET /api/v1/tenants/{tenant}/users/{user}/passkeys` (`tugra:users:read`) answers `{"items": [...]}`, oldest first. An item has `id`, `name`, `created_at`, `last_used_at` (absent if never used), `transports`, `backup_eligible` (a synced passkey), `backup_state`, `user_verified` and `clone_warning`. There is no key material, no credential id and no user handle in any answer. The user list and the user have `passkey_count`.
- `DELETE .../users/{user}/passkeys/{passkey}` (`tugra:users:write`) removes it and answers `204`, for example after a lost device. It follows the escalation rule of the other changes of a user. Sessions stay. The event is `passkey.remove`, with the user in its details.

## Settings and the MFA policy

`GET` and `PUT /api/v1/tenants/{tenant}/settings` read and replace the settings of a tenant, and with the tenant `system` those of the system realm. Reading needs `tugra:settings:read`, replacing `tugra:settings:write`. `PUT` replaces the settings, so omitted lifetimes and lists have their defaults, with one exception: `mfa`.

`mfa` is `off`, `optional` or `required`, `off` for a new tenant. A request without `mfa` keeps the current value, and the answer shows it, so a caller that does not know the field cannot turn MFA off by replacing the settings. Another value is `400 invalid_request`.

- A tenant administrator with `tugra:settings:write` sets the policy of their tenant only. The system realm needs a token of the system realm: a tenant token for `/tenants/system/...` is `401`.
- Settings that the configuration file defines answer `409 managed_by_configuration`, `mfa`, `security_notices`, `account_page`, `suspicious_sign_in` and `token_claims` included.
- Every change is a `settings.update` event with the policy before and after, see [audit.md](audit.md).
- `security_notices` is `on` or `off`, `on` for a new tenant. It says whether users get an email when their password, second factor or email address changes, or when someone else ends all their sessions, see [Security notices](tokens.md#security-notices). Like `mfa`, a request without it keeps the current value, and the answer shows it, so a caller that does not know the field cannot turn the notices off. The `settings.update` event has `security_notices`, the value in force after the change. Another value is `400 invalid_request`.
- `suspicious_sign_in` is `off`, `notify` or `step_up`, `off` for a new tenant. It says what happens when a user signs in from a network or browser they have not used before, see [Unusual sign-ins](tokens.md#unusual-sign-ins). A request without it keeps the current value, and the answer shows it. The `settings.update` event has `suspicious_sign_in`. Another value is `400 invalid_request`.
- `account_page` is `on` or `off`, `on` for a new tenant. It says whether the tenant serves the built-in [account page](tokens.md#account-page). A request without it keeps the current value, like `security_notices`, and the answer shows it. The `settings.update` event has `account_page`. Another value is `400 invalid_request`.
- `token_claims` is `roles_and_permissions` or `roles_only`, `roles_and_permissions` for a new tenant. With `roles_only`, access tokens, ID tokens and UserInfo carry the roles and no `permissions` claim, see [Roles only](tokens.md#roles-only). A request without it keeps the current value, like `security_notices`, and the answer shows it. The `settings.update` event has `token_claims`. Another value is `400 invalid_request`.
- `personal_access_tokens` is `on` or `off`, `off` for a new tenant, and `off` is the only value for the system realm. `personal_access_token_max_days` (0 to 3650, 365 by default) is the longest life of a token, and 0 means no maximum, which also allows a token that never expires. `personal_access_token_password_change` is `revoke` (the default) or `keep`: whether a password change revokes the tokens of that user. A request without them keeps the current values. The `settings.update` event has all three. Another value is `400 invalid_request`. See [Personal access tokens](guides/personal-access-tokens.md).
- `scim_email_verified` is `on` or `off`, `off` for a new tenant. With `on`, an email address that [SCIM](guides/scim.md#email-verified-by-the-source) creates or changes counts as verified. A request without it keeps the current value, like `security_notices`, and the answer shows it. The `settings.update` event has `scim_email_verified`. Another value is `400 invalid_request`. It has no effect for the system realm, which has no SCIM.
- What `required` does to open sessions, and how to roll it out, is in [Turn on MFA](installation.md#turn-on-mfa).

## Second factor

A user answer has `mfa_enabled`: `true` if the user has set up a second factor, and `recovery_codes_left`, how many recovery codes the user has (`0` without a factor). It is a count only: nobody, an administrator included, can read the codes. A setup that was not confirmed with a code does not count.

`DELETE /api/v1/tenants/{tenant}/users/{user}/mfa` resets the second factor, for a user who lost the device: it removes the authenticator app, its recovery codes and **every passkey** of the user. It needs `tugra:users:write` and answers `204`. Like a password change by an administrator, it ends every session of the user, so the user signs in again and can set up a new factor. A user whose only way to sign in was a passkey gets a new one with a password reset.

- The escalation rules apply: nobody resets a user who holds a `tugra:` permission that they do not hold. The answer is `403 escalation`, and a `user.mfa_reset` event with the outcome `denied` is recorded.
- It answers `404 not_found` for a user without a second factor and without a passkey, a deleted user and a user of another tenant. Nothing ends then.
- It answers `409 conflict` for the tenant `system`, also to a system administrator. A system administrator who lost the device is reset from the command line, see [Reset the second factor of a system administrator](installation.md#reset-the-second-factor-of-a-system-administrator).

### Recovery codes

`DELETE /api/v1/tenants/{tenant}/users/{user}/mfa/recovery-codes` deletes the recovery codes of a user, for example after the user showed them to somebody. It needs `tugra:users:write` and answers `204`. The second factor and the sessions stay, and the user makes new codes on the account page with the password and a code. The escalation rules, the `409` for the tenant `system` and the `404 not_found` for a user without codes work as for the reset of the factor. The event is `user.mfa_recovery_reset`, and the user gets a security notice. The reset of the factor itself deletes the codes too.

### Enrolment code

`POST /api/v1/tenants/{tenant}/users/{user}/mfa/enrolment-code` issues a one-time code for a user who has no second factor, under the policy `required`. The user types it, besides the password, where they set up the first factor, see [Setting up the first factor](tokens.md#setting-up-the-first-factor-under-required). It is for the user who cannot get the code by email: an address that is not verified, or a tenant without a working email server. It needs `tugra:users:write`, the same right as the reset above, because it has the same reach: whoever may reset the factor of a user may let them set up a new one. It answers `201` with `{"code": "12345678", "expires_in": 600}` and `Cache-Control: no-store`.

- The code is shown once. Tugra stores only a keyed hash, so it cannot show the code again. Another request replaces the code. Give the code to the user over a channel that you trust, and not over the one that the attacker may read.
- It works once, for 10 minutes, and 5 wrong tries discard it. A password change, a suspension, a reset and ending the sessions of the user also discard it.
- The escalation rules apply as for the reset: `403 escalation`, and the event `user.mfa_enrol_code_issue` with the outcome `denied`. `404 not_found` for a user that does not exist or is in another tenant. `409 conflict` for a user who has a second factor already, for a user who is not active, and for the tenant `system`: a system administrator gets the code from the command line, see [Turn on MFA](installation.md#turn-on-mfa).
- The event `user.mfa_enrol_code_issue` names the caller and the user. It never has the code.

## Caller, search and configuration ownership

These help a user interface, and other callers too.

- `GET /api/v1/me` says who the token is: `realm` (a tenant id, or `system`), `subject` (the user or client id), `type` (`user` or `client`), `system` (the caller belongs to the system realm) `permissions`, the `tugra:` permissions that the caller holds now, and `every_permission`, whether these are all of them ([why it matters](#settings-that-need-every-permission)). Any valid management token will do, from a tenant or from the system realm, and no permission is needed. The permissions are read from the database, not from the token, so a role that was changed shows at once. A system caller holds all of them, so all are listed. A token that is not valid, or whose user is suspended or deleted, or whose session ended, or whose client is disabled, is `401 invalid_token`. The answer is about the caller only.
- `GET`, `POST /api/v1/me/tokens` and `DELETE /api/v1/me/tokens/{token}` list, make and revoke the [personal access tokens](guides/personal-access-tokens.md) of the signed-in user. They need a user token of a tenant, and no permission. A client, a user of the system realm and a personal access token itself get `403 insufficient_permission`. An administrator with `tugra:users:read` lists the tokens of a user with `GET /api/v1/tenants/{tenant}/users/{user}/tokens`, and with `tugra:users:write` revokes one with `DELETE .../tokens/{token}`. A token's secret is shown once, in the answer to `POST`.
- `GET .../users?q=text` lists only the users whose email, username or name holds the text, in any case. It is plain text: `%` and `_` match themselves, and the text goes to the database as a parameter. It is trimmed, at most 100 characters, with no control characters, else `400 invalid_request`. It needs `tugra:users:read`, stays in the tenant of the path and never finds a deleted user, whose personal data is gone. `limit` and `after` work as without `q`, and the order is by id. Without `q`, or with an empty one, the list is as before.
- Objects that the configuration file defines have `locked: true` when they are read: tenants (with their settings), the settings of the system realm, permissions, roles and clients, the SMTP settings and the identity providers. A change of such an object answers `409 managed_by_configuration`. An object that left the file has `locked: false`. `locked` is read-only. The settings of a tenant can be sent back to `PUT` as they were read, and the flag is ignored.

Search has no index of its own. A substring match cannot use a b-tree index, and a trigram index would need the `pg_trgm` extension, which a database user without the right to create extensions cannot add. The query reads the users of one tenant in id order through the index on `(tenant_id, id)` and stops at the page size, so a page costs a scan of the tenant at worst. That is a few milliseconds for tens of thousands of users per tenant. If a tenant grows far beyond that and search is slow, add the extension and a `gin (lower(email) gin_trgm_ops)` index, and the query can use it with `ILIKE`.

## Audit log

`GET /api/v1/tenants/{tenant}/audit-events` lists the [audit events](audit.md) of one tenant, newest first. It needs `tugra:audit:read`. `tenants/system` is the log of the system realm. A tenant token reads its own tenant only, and the log of the system realm needs a system token, as for every other endpoint. The API only reads: nothing here changes or deletes an event.

An event has `id`, `at` (RFC 3339), `action`, `outcome`, `actor` (`type`, `id`, `realm`), `target` (`type`, `id`) and `details`. The `id` is a decimal number in a string. Some values were chosen by a caller, such as a name or a client id. They are JSON strings and nothing else. Show them as text, never as markup.

Filters, all optional and combined with and:

| Parameter | Matches |
|---|---|
| `from`, `to` | events with `from <= at < to`, RFC 3339 times from 1970 on. `from` must be before `to`. |
| `action` | this action exactly, such as `user.sign_in` |
| `outcome` | `success`, `failure` or `denied` |
| `actor_id` | the actor with exactly this id |
| `target_type`, `target_id` | the target with exactly this type or id |

Values are matched exactly, in the case they have, and are not patterns. An action that no event has gives an empty list. A parameter that is unknown, given twice, empty or malformed, a time that is not RFC 3339, `from` not before `to`, or an `after` that is not an event id, is `400 invalid_request`. It is never ignored, because that would show more than the caller asked for.

Pages work like other lists (`limit` 1 to 500, 100 by default, `after` is the `next` of the previous page), with one promise: the cursor is the id of the last event, and a page is "events with a smaller id". New events have larger ids, so they do not shift the pages. Every event that existed when the first page was read is returned once, also while others are written. Events written after that may not show. A filter is applied on every page, so send the same filters with `after`. An event that is committed late can have a smaller id than one that is already visible. A walk that is past that id does not show it, and the next walk does.

Each filter has an index that ends in the event id, so a page costs what it returns, also for a log of millions of events.

## Not yet in the API

Tenant deletion comes with the feature it belongs to.
