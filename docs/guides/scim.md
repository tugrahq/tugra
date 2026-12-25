# Provisioning users with SCIM

Tugra speaks [SCIM 2.0](https://datatracker.ietf.org/doc/html/rfc7644), so an identity source such as Microsoft Entra ID or Okta can create, change, disable and delete the users of a tenant. It covers Users and Groups: a SCIM group is a role of the tenant, and its members are the users who hold the role.

The endpoint of a tenant is `<TUGRA_PUBLIC_URL>/t/<tenant>/scim/v2`. Below, Tugra is `https://id.example.com` and the tenant is `acme`.

## What Tugra supports

- Resources: `User` and `Group`. Discovery: `ServiceProviderConfig`, `ResourceTypes`, `Schemas`.
- `GET /Users` with `startIndex`, `count` (at most 200) and a `filter`. A filter is one or more `eq` tests joined by `and`, on `userName`, `externalId`, `emails.value`, `id` or `active`. Any other filter is `400` with `invalidFilter`. The values of `userName` and `emails.value` are compared in lower case.
- `GET /Groups` takes the same paging and the filters `displayName eq` (in any case) and `id eq`.
- `POST`, `GET`, `PUT`, `PATCH` (`add`, `replace`, `remove`, with the paths that Entra and Okta send, such as `emails[type eq "work"].value`) and `DELETE`.
- Not supported, and reported so in `ServiceProviderConfig`: bulk, sort, ETag and change password. `phoneNumbers` and other attributes that Tugra does not store are accepted and ignored.
- Errors use the SCIM error schema. A user name or external id that is in use is `409` with `uniqueness`.

## Who may call it

The caller is a client of the tenant with `management_api: true` and a role that holds `tugra:scim:write` (and `tugra:scim:read`, which `write` does not imply). It gets a token with the grant `client_credentials` and `audience=tugra`, as described in [the management API](../management-api.md#calling-it). No other secret exists.

- A token of another tenant or of the system realm is `401`. A user token and an admin panel cookie are `401` too.
- `tugra:scim:read` allows the `GET` requests. Everything else needs `tugra:scim:write`.
- The escalation rules of the management API apply: the client cannot change a user who holds a `tugra:` permission that the client does not hold. That is `403`, and the audit log has a `denied` event.

An example of the configuration file:

```yaml
tenants:
  - id: acme
    name: Acme
    roles:
      - id: scim
        name: SCIM provisioning
        permissions: [tugra:scim:read, tugra:scim:write]
    clients:
      - id: idp
        name: Identity source
        secret: ${IDP_SECRET}
        grants: [client_credentials]
        management_api: true
        roles: [scim]
```

Access tokens last 10 minutes. An identity source that can fetch a token with the client credentials itself (Okta with OAuth 2.0, a script, a gateway) works as it is. Entra ID asks for one fixed "secret token" that does not expire, which this kind of token cannot be. Until Tugra has personal access tokens, put a small gateway in front that does the token request, or run the provisioning job yourself.

## How users map

| SCIM | Tugra |
|---|---|
| `userName` | the username, or the email address if it has an `@` (then the user has no username) |
| `emails` | the email address: the primary one, else the one of type `work`, else the first. It is ignored when `userName` is an address. |
| `name`, `displayName` | the name, one string. `name.formatted` wins, then `displayName`, then `givenName` and `familyName` joined. A change of one part alone is ignored. |
| `externalId` | `externalId`, unique in the tenant |
| `active` | `false` suspends the user and ends all their sessions; `true` makes them active again |
| `id` | the id of the user |

In answers, `userName` is the username if the user has one, otherwise the email address.

- A user that SCIM creates has no password and an email address that is **not verified**, unless the tenant sets [email verified by the source](#email-verified-by-the-source). The user is `invited`, and gets the invitation email if the tenant has [SMTP](../installation.md#email-smtp) set up. The user sets a password from the link, or signs in with Google or Apple if the address matches.
- A user that is made active again is `active` if they can sign in, and `invited` (with a new invitation) if they cannot.
- `DELETE` does what the management API does: the user is anonymised, loses sessions and role assignments, and stays out of every list. The same user name and external id can be used again.
- A change of the email address through SCIM makes the new address unverified (unless the tenant sets [email verified by the source](#email-verified-by-the-source)) and invalidates the links that were sent to the old one.

## How groups map

A group is a role. Its `id` is the id of the role, and `members[].value` is the id of a user.

- A new group gets the id that its `displayName` makes: lower case letters and digits, with a hyphen for each run of other characters, at most 64 characters (`Ops / On-Call` becomes `ops-on-call`). A name that makes the id of a role that exists is `409` with `uniqueness`, and a name without a letter of A to Z or a digit is `400`.
- A group made through SCIM has no permissions, and SCIM cannot give a role any. The roles that you made some other way are groups too, with their members, and `externalId` of a group is ignored.
- `displayName` is the name of the role and can be changed. A role that the configuration file owns cannot be renamed or deleted (`400` with `mutability`); who holds it can change, as it can through the management API.
- Changing the members gives the role to users, or takes it from them. A member has to be a user of the tenant who is not deleted (`400` otherwise). `add`, `remove` (with a filter such as `members[value eq "..."]`, or with the members in the value, as Entra sends it) and `replace` all work; deleting a user takes the roles from them.
- The escalation rules apply: a role that holds a `tugra:` permission that the client lacks cannot be renamed, deleted or given to anyone, and a user who holds such a permission cannot be added or removed. Both are `403`, with a `denied` event in the audit log.
- Reading a role needs `tugra:scim:read` only, so the client sees the members of every role of the tenant.
- The `groups` attribute of a user is served and read only: it lists the roles that the user holds, with `value` (the id of the role), `display` (its name), `$ref` and `type` `direct`. It is in `GET /Users` and in each user that a write returns. A `groups` in a `PUT` or a `PATCH` is ignored; change the roles of a user through the group, as its members.
- `externalId` of a group is accepted and ignored: a role has no external id.

## Email verified by the source

By default the address of a user that SCIM provisions is not verified, so the user proves it with the link of the invitation. If your identity source is authoritative for addresses (it only holds addresses that people proved), set the tenant setting `scim_email_verified` to `on`, in the management API (`PUT /tenants/{tenant}/settings`), the admin panel under Settings, or the configuration file (`settings.scim_email_verified`, see [the configuration file](../declarative-config.md#scim-email-verified)). With `on`:

- A user that SCIM creates with an address has it verified. The user is still `invited` and chooses a password from the invitation, or signs in with Google or Apple, which then links without any clean-up.
- A write that gives an existing user an address (a new one, or the same one again) marks it verified. A user without an address has nothing to verify.
- Tugra does not trust an account that somebody else may have made. If the address of an `active` or `suspended` user was **not** verified before, the write first removes their password, sessions, second factors, passkeys, personal access tokens and linked identities, makes the user `invited` and sends an invitation (the rule against [pre-registration takeover](../decisions.md#pre-registration-takeover), the same as when a Google account is linked). A user whose address was verified keeps everything, also when the source changes the address. To avoid the clean-up for an account that is in use, verify its address first through the management API.
- A user is never merged: `POST` with an address that a user holds is `409`.
- Only SCIM sets it. The setting is not retroactive: an address is verified at the next write of that user, which most sources do on every sync. Turning it off does not unverify anything.
- The audit event `user.update` has `email_verified_by_source`, `email_verified_before` and `account_cleaned`. The event `user.create` has `email_verified`.

`phoneNumbers` stays ignored. A number that a source sends would be unverified anyway, and a missing attribute cannot be told from a number to remove, so Tugra leaves numbers to the users, see [phone numbers](sms.md).

## Microsoft Entra ID

1. In Entra, add an enterprise application and open **Provisioning**. Set the mode to **Automatic**.
2. Tenant URL: `https://id.example.com/t/acme/scim/v2`. Entra needs a token that does not expire, see above.
3. Under **Mappings**, map `userPrincipalName` to `userName` (matching), `mail` to `emails[type eq "work"].value`, `displayName` to `displayName`, `objectId` to `externalId`, and `Switch([IsSoftDeleted], , "False", "True", "True", "False")` to `active`. Remove the mappings for attributes that Tugra does not store. For groups, keep `displayName` and `members`, which Entra matches by `displayName`.
4. Test the connection, then start provisioning.

Entra sends `active` as the text `"True"` or `"False"` and looks a user up by `userName` before it creates one. Both work.

## Okta

1. Add a SCIM 2.0 application. Base URL: `https://id.example.com/t/acme/scim/v2`. Unique identifier field: `userName`.
2. Authentication: HTTP header or OAuth 2.0 bearer token, with a token for the client.
3. Enable **Push New Users**, **Push Profile Updates** and, for roles, **Push Groups**. Okta finds a group by `displayName eq`.

Okta deactivates a user with `PATCH` and `{"active": false}`, and sends the whole profile with `PUT`. Both work.

## What is recorded

Group changes are `role.create`, `role.update` and `role.delete`, and each member who is added or removed is a `user.role_assign` or `user.role_remove`. Every change is an [audit event](../audit.md) with the actor type `scim`, the id of the client and no personal data. The metric `tugra_scim_operations_total` counts the requests by operation and result, see [Metrics](../installation.md#metrics).
