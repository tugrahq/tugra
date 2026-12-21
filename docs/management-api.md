# Management API

The management API manages tenants, settings, users, roles, permissions and clients over HTTP and JSON. It is served below `/api/v1`. [openapi.json](openapi.json) describes every endpoint, and CI fails if it differs from the code: it is generated from the route table and the request and response types.

## Calling it

Send an access token for the audience `tugra` in the `Authorization: Bearer` header. How to get one, and what the permissions mean, is in [architecture.md](architecture.md#management-api) and [tokens.md](tokens.md#audience).

- A token issued by a tenant manages that tenant: `/api/v1/tenants/{tenant}/...`. Using it for another tenant is `401`.
- A token issued by the system realm manages every tenant, `/api/v1/tenants/system/...` (the system administrators), and the instance: `GET` and `POST /api/v1/tenants`. Rotating a signing key is system-only: a tenant token gets `403` with `system_only` for it, even with every permission.
- Each endpoint needs one permission, listed in the document as `x-tugra-permission`. Reading needs a `:read` permission, changing needs the `:write` one.

## Conventions

- Bodies are JSON with `Content-Type: application/json`, at most 64 KiB. Unknown fields are refused, so a misspelled field fails instead of being ignored.
- `PUT` replaces the object. Send every field you want to keep.
- Lists return `{"items": [...], "next": "..."}` in a stable order. Send `next` as `after` to get the next page. `limit` is 1 to 500, 100 by default.
- Errors are `{"error": "code", "error_description": "..."}`. Codes: `invalid_request` (400), `invalid_token` (401), `insufficient_permission`, `escalation` and `system_only` (403), `not_found` (404), `conflict` (409), `managed_by_configuration` (409), `last_administrator` (409, the last active system administrator cannot be suspended or deleted), `busy` (503) and `server_error` (500). A `server_error` says nothing more. The details are in the log. `busy` means that too many changes wait for the same tenant, and this one gave up after 15 seconds. It carries a `Retry-After` header. The change was not made, so it is safe to send it again after the wait.
- Responses carry `Cache-Control: no-store`.
- A deleted user does not exist for the API. Deleting a user removes personal data and ends their sessions.
- A secret is returned once, when it is added. Tugra keeps only its hash.

## Escalation

The rules of [architecture.md](architecture.md#authorization) apply to every endpoint. A refused change is `403` with `escalation`, or with `system_only` when only a system administrator may make it. Changes that depend on what they read, such as assigning a role, take turns per tenant across all replicas, so two administrators cannot together do what neither may do alone.

## Clients and OpenID Connect

A client has `redirect_uris`, `post_logout_redirect_uris`, `scopes`, `login_url` and `login_client`. The rules are in [tokens.md](tokens.md#client-capabilities). `pkce_required` is read-only. Because `PUT` replaces the client, omitting a list empties it. Setting, changing or removing `login_url` is `403` with `system_only` for a tenant token, and so is any change of a client that has one, such as deleting it or adding a secret.

## User sessions

`GET /api/v1/tenants/{tenant}/users/{user}/sessions` lists the open sessions of a user, in id order and in pages. It needs `tugra:users:read`. A session has one of two types:

- `sso`: a single sign-on session of a browser, made by the built-in sign-in page.
- `client`: the session of a client. `client_id` names the client. `sso_session_id` is set if it came from a browser sign-in, and is absent for a sign-in through the direct API.

Each entry has `created_at`, `last_used_at`, `auth_time` (when the user signed in) and `expires_at`. A client uses its session when it refreshes. `expires_at` is when the session stops working unless it is used before. A session that has ended, or can no longer be refreshed, is not listed. A client session without `offline_access` expires with its sign-in at the latest. One with `offline_access` is limited by the refresh token lifetimes only, so it can stay in the list after its sign-in is gone, and its `sso_session_id` then names a session that is not listed and cannot be ended: end the client session, or every session of the user. No token or cookie is ever returned.

`DELETE .../sessions/{session}` ends one session and `DELETE .../sessions` ends every session of the user. Both need `tugra:users:write` and follow the [escalation](#escalation) rules for users. Ending an `sso` session ends its client sessions, and their refresh tokens stop working. Ending only a client session leaves the browser signed in, so the client can get a new session without a password. To sign the browser out, end the `sso` session. A session that is not an open session of that user is `404`.

Access tokens that are already issued stay valid until they expire, at most 10 minutes. UserInfo and the management API refuse them at once.

## Not yet in the API

Tenant deletion, MFA reset, the audit log and SMTP settings come with the features they belong to.
