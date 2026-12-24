# Personal access tokens

A personal access token (PAT) lets a script or a tool call Tugra as one user, with no browser sign-in. It is a bearer token for the [management API](../management-api.md) and for [UserInfo](../tokens.md). It cannot sign in, has no refresh token, and never gives more than its user may do at the time of the call.

## Turn it on

The setting is per tenant and off by default. Set `personal_access_tokens: on` in the [configuration file](../declarative-config.md#personal-access-tokens), in the admin panel (Settings), or with `PUT /api/v1/tenants/{tenant}/settings`. The system realm has no tokens.

| Setting | Meaning |
|---|---|
| `personal_access_tokens` | `on` or `off` (default). Turning it off stops every token at once. They are not deleted, so turning it on again brings them back. |
| `personal_access_token_max_days` | The longest life of a token, 365 by default. `0` means no maximum and allows a token that never expires. A token has 90 days if its maker names none (less if the maximum is lower). |
| `personal_access_token_password_change` | `revoke` (default) deletes the tokens of a user when their password changes or is reset. `keep` leaves them. |

## Make a token

A signed-in user makes a token on the [account page](../tokens.md#account-page) (password required), or with `POST /api/v1/me/tokens` and the user's own access token:

```json
{"name": "deploy script", "scopes": ["tugra:users:read"], "expires_in_days": 30}
```

The answer has the token once. Tugra stores only its SHA-256 hash, so a lost token cannot be shown again: make a new one.

- **Scopes.** `openid`, `profile` and `email` select what UserInfo returns. Any permission the user holds at that moment can be named too. A scope the user does not hold is `400`. A token has at most 100 scopes, and a user has at most 50 tokens.
- **Expiry.** `expires_in_days` or `never_expires: true`, within the tenant maximum.
- **No tokens from tokens.** A token cannot make, list or revoke tokens.

## Format and secret scanning

A token looks like `tgt_pat_<id>_<secret>`: a 16-character id and a 52-character secret in lowercase base32. Register this pattern at your secret scanner (for example the custom patterns of GitHub secret scanning):

```
tgt_pat_[a-z2-7]{16}_[a-z2-7]{52}
```

A leaked token is revoked by its owner or an administrator; the `<id>` in the text says which one.

## Use a token

```
curl -H "Authorization: Bearer tgt_pat_..." https://id.example.com/api/v1/tenants/acme/users
curl -H "Authorization: Bearer tgt_pat_..." https://id.example.com/t/acme/userinfo
```

- What the token may do is its scopes **and** the permissions its user holds now. Remove a role from the user and the token loses it.
- A token works only in the tenant of its user. Another tenant, `/tenants`, and the system realm are `401`.
- UserInfo needs the `openid` scope and returns the claims for the OpenID Connect scopes of the token.
- [SCIM](scim.md) takes client credentials only: a token is refused there.
- `GET /api/v1/me` shows the token id.
- A token is refused with `401 invalid_token` when it is wrong, expired, revoked, or when its user is not active or the tenant turned tokens off. Too many wrong tokens from one address, or for one token id, give `429 rate_limited` with `Retry-After`.

## Revoke

- The user: the account page, or `DELETE /api/v1/me/tokens/{token}`.
- An administrator: the user's page in the admin panel, or `DELETE /api/v1/tenants/{tenant}/users/{user}/tokens/{token}` with `tugra:users:write`. `GET .../tokens` lists them with `tugra:users:read`: name, scopes, expiry, `last_used_at` and the last address.
- Automatically: when the user is suspended or deleted, and, by default, when their password changes.

## Audit and metrics

`pat.create` and `pat.revoke` are written for each change. `pat.use` is written for the first use of a token and for each refusal of a known token, not for every call. The metric `tugra_personal_access_token_uses_total{result}` counts all uses. See [audit.md](../audit.md) and [installation.md](../installation.md#metrics).
