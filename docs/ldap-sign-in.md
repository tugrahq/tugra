# Sign in with LDAP or Active Directory

A tenant can let people sign in with the password they have in a directory server: OpenLDAP, Active Directory, FreeIPA or any server that speaks LDAP version 3. Tugra never stores that password. It searches the directory for the person with a service account, then tries to bind as the entry it found with the password that was typed. A bind that works is a sign-in.

This is a way to check a password. It is not single sign-on: there is no redirect, and the person types the password into the Tugra sign-in form (or into your own form that calls the sign-in API).

## What it does

- A person signs in with a login (an address, or a user name, whatever the user filter searches for) and the directory password.
- The first successful sign-in of a person with no local password creates the user, if the tenant allows it (`allow_sign_up`), and links the directory entry as an [external identity](social-login.md) of type `ldap`. Later sign-ins find the user by that identity. The identity is the **subject attribute** of the entry (`entryUUID` on OpenLDAP, `objectGUID` on Active Directory), never the login or the DN, so a rename in the directory does not change who the person is.
- Without `allow_sign_up`, only a user who already exists and is linked (or is linked by address, see below) can sign in.
- A user with a local password keeps signing in with it. The directory is asked only for people who have no local password, or, with `ldap_first`, first for everybody (the local password is then the second chance).
- The same rules as for the other providers apply to a new identity: it needs an address (`mail_attribute`); an address of a user who exists is linked only if `link_by_email` is on (it needs `allowed_domains`); a user who holds a `tugra:` permission is never linked by address; an invited user is linked and made active.
- The second factor, the sessions and the rate limits of the tenant apply as for a local password. A wrong directory password counts as a wrong password for the login and for the address of the caller, and the sign-in of a locked login is refused before the server is asked.
- Every failure is the same answer as a wrong password: `invalid_credentials`. The reason (not found, more than one entry, a wrong password, the server down) is only a class in a metric, never in the answer.

## Where it applies

The directory is asked at one place, `Authenticator` in `internal/signin`, so it covers every flow that checks a password for a user of a tenant: the direct sign-in API, the browser sign-in form of the tenant, the admin panel, a custom login page that calls the API (`login_url`), and the password check of the account page when it asks a person to prove who they are again. It does **not** apply to the system realm, to changing a password (a local password is never copied into the directory and the directory is never changed: a user of the directory who needs a new password changes it there), or to the password reset by email (a user who has no local password and an LDAP identity gets no link, so that nobody can give the account a second password that the directory cannot take away).

## Set it up

Panel: **Settings, LDAP**. API: `PUT /api/v1/tenants/{tenant}/ldap` (see the [management API](management-api.md#ldap)). Reading needs `tugra:settings:read`, testing `tugra:settings:write`, and changing or removing [every `tugra:` permission](management-api.md#settings-that-need-every-permission).

| Field | Meaning |
|---|---|
| `url` | `ldaps://host[:636]`, or `ldap://host[:389]`. With `ldap://` Tugra always upgrades the connection with StartTLS before it sends a bind, and refuses a server that does not offer it. There is no way to turn this off for a tenant. |
| `ca_cert` | PEM of the authority that signed the server certificate, for the internal authority of a company. When set, only it is trusted. Left out, the system roots are. The certificate and the host name are always verified. |
| `bind_dn`, `bind_password` | The service account that searches. Give it read access to the user base and nothing else. The password is encrypted at rest like the SMTP password, never returned and never logged, and it is kept when you save again without one, but only while the URL and the bind DN stay as they are. |
| `user_base` | Where the search starts. The whole subtree below it is searched. |
| `user_filter` | The search filter, with `{login}` where the typed login goes, such as `(&(objectClass=person)(mail={login}))`. The value is escaped as an LDAP filter value (RFC 4515), so `*`, `(`, `)`, `\` and NUL cannot add or change a condition. The search must find **exactly one** entry: none or two or more is a failed sign-in. |
| `group_filter` | Optional second filter that the entry must match as well, such as `(memberOf=cn=tugra,ou=groups,dc=example,dc=com)`. Tugra combines the two filters with `&`. It does not map groups to roles (see below). |
| `mail_attribute`, `name_attribute`, `subject_attribute` | Attributes read from the entry: `mail`, `displayName` and `entryUUID` by default. The subject must have exactly one value. A binary value (`objectGUID`) is stored as hex. |
| `timeout_seconds` | The time for one sign-in at the server (connect, TLS, search, bind together), 1 to 30, default 5. |
| `max_connections` | How many sign-ins of the tenant one instance runs at the server at once, 1 to 20, default 5. More wait a short time and then fail as busy. |
| `ldap_first`, `allow_sign_up`, `link_by_email`, `default_roles`, `allowed_domains` | As for the [other providers](social-login.md#generic-openid-connect-providers). `allowed_domains` limits the address of the entry, and is checked before the password is tried. |

Use **Test** (`POST .../ldap/test`, with an optional `login`) to check the connection, the bind of the service account and, with a login, that the search finds one entry. It never binds as a person and answers a class of failure only.

### The operator's part

Tugra connects out, so the host must pass the [outgoing request guard](installation.md#outgoing-requests). LDAP ports are 389 and 636. A host in a private network needs an entry in `TUGRA_OUTBOUND_ALLOWED_HOSTS`, such as `ldap.corp.example:636` (or `10.20.0.0/16`); a server on another port needs `host:port`. A tenant administrator cannot widen this. For tests, `TUGRA_LDAP_ALLOW_PLAIN=true` lets a server be used over plain `ldap://` without StartTLS. Never use it in production: the passwords would cross the network in clear text. The setting is read from the environment only.

### OpenLDAP

```json
{
  "enabled": true,
  "url": "ldaps://ldap.corp.example",
  "ca_cert": "-----BEGIN CERTIFICATE-----\n...",
  "bind_dn": "cn=tugra,ou=services,dc=corp,dc=example",
  "bind_password": "...",
  "user_base": "ou=people,dc=corp,dc=example",
  "user_filter": "(&(objectClass=inetOrgPerson)(|(mail={login})(uid={login})))",
  "group_filter": "(memberOf=cn=tugra-users,ou=groups,dc=corp,dc=example)",
  "subject_attribute": "entryUUID",
  "allow_sign_up": true
}
```

`entryUUID` is an operational attribute that OpenLDAP keeps; the service account needs to be allowed to read it. `memberOf` needs the `memberof` overlay.

### Active Directory

```json
{
  "enabled": true,
  "url": "ldaps://dc1.corp.example",
  "bind_dn": "CN=tugra,OU=Service,DC=corp,DC=example",
  "bind_password": "...",
  "user_base": "DC=corp,DC=example",
  "user_filter": "(&(objectCategory=person)(objectClass=user)(!(userAccountControl:1.2.840.113556.1.4.803:=2))(|(userPrincipalName={login})(sAMAccountName={login})))",
  "group_filter": "(memberOf:1.2.840.113556.1.4.1941:=CN=Tugra,OU=Groups,DC=corp,DC=example)",
  "mail_attribute": "mail",
  "subject_attribute": "objectGUID"
}
```

`objectGUID` is stable for the life of the account. The filter above skips disabled accounts; `1.2.840.113556.1.4.1941` makes the group match nested groups. Prefer a domain controller name that is on the certificate, or the name of the domain. Use port 3269 (the global catalog over TLS) with `ldaps://dc1.corp.example:3269` if users are in several domains of one forest, and add the host to the allow list. The bind with a user principal name or `sAMAccountName` is not used: Tugra binds as the DN that the search found.

## Security notes

- The password reaches the directory only after a search found exactly one entry, only over TLS, and never when it is empty (many servers accept an empty password as an anonymous bind, and call that a success). An empty or too long password, or a login with a control character, is refused before any network call.
- Referrals and aliases are not followed, so a server cannot send Tugra to another host, and the search asks for at most two entries.
- TLS verification cannot be turned off. The CA setting adds trust for that tenant's server only.
- The time of a failed directory sign-in is made close to the time of a wrong local password by a decoy hash, but a sign-in that reaches the server takes network time that a local one does not. The rate limits, not the timing, are the defence against guessing, and the answers never say which case it was.
- A person who is **disabled or removed in the directory** cannot sign in again with a password, but sessions that exist stay valid: Tugra does not poll the directory. Refresh tokens work until `refresh_token_max_ttl` (and `refresh_token_idle_ttl`) of the tenant, so set those to the time that you accept, or suspend the user in Tugra (that ends the sessions) as part of off-boarding.
- Nothing from the directory goes into logs or the audit log: no login, address, DN, subject or password. See [audit events](audit.md).
- Sign-ins with a directory do not set the `idp` claim that a social sign-in sets.

## Not in scope

Groups are not synced to roles (use `default_roles` for new users and the management API or SCIM for the rest), and a password is never changed in the directory.

## Metrics and audit

`tugra_outbound_requests_total{purpose="ldap",class}` counts the connections (`ok`, or `blocked_address`, `blocked_scheme`, `timeout`, `unreachable`, `bad_response`). A rise of `blocked_address` is a host that needs an entry in `TUGRA_OUTBOUND_ALLOWED_HOSTS`. Audit events: `ldap.update`, `ldap.test`, and for a user that a sign-in created or linked, `user.create` and `identity.link` with `via: ldap`. A failed sign-in is the usual `user.sign_in` failure with `invalid_credentials`.

## Tests

The tests run against an in-process fake LDAP server (`internal/ldapauth/ldaptest`), not against OpenLDAP, because it needs no container service on the CI runner and can make the cases a real server will not make on demand: a referral, a slow or silent server, a certificate of another authority, two entries for one login, a StartTLS refusal. It speaks the real protocol through the same BER library as the client. To run the checks against OpenLDAP or Active Directory once, use the **Test** button with a login on your own setup.
