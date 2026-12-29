# Declarative configuration

You can describe the stable parts of an installation in a YAML file and keep it in Git. The file is optional. Set its path in `TUGRA_CONFIG`. An example is in [examples/tugra.yaml](../examples/tugra.yaml).

This is not a continuous GitOps reconciler. Tugra reads the file when it starts. Your deployment tool (Helm, Argo CD, or anything else) restarts Tugra when the file changes.

## Status

Tugra reads the file at startup, checks it, and applies it. A file that is wrong stops startup before anything changes. Supported are tenants, tenant settings (`refresh_token_idle_ttl`, `refresh_token_max_ttl`, `sso_session_idle_ttl`, `sso_session_max_ttl`, `invitation_ttl`, `token_metadata_claims`, `mfa`, `security_notices`, `account_page`, `suspicious_sign_in`, `scim_email_verified`, `page_title`, `logo`, `default_locale`; `page_title` and `logo` are [branding](tokens.md#branding), `default_locale` is the [language](guides/languages.md) of the pages and emails), the same settings for the system realm in `system.settings`, [SMTP settings](#smtp), [identity providers](#identity-providers), permissions, roles, and clients with all their settings, including those for OpenID Connect (see below). The other keys of the format are errors until a version supports them: `password_min_length` and `access_token_ttl`.

A client can have these settings for OpenID Connect. They follow the same rules as in the management API, which [tokens.md](tokens.md#client-capabilities) lists, and they need the `authorization_code` grant. The authorization endpoint answers requests of such a client, and the token endpoint redeems its codes.

| Key | Meaning |
|---|---|
| `redirect_uris` | where the browser may be sent back after sign-in |
| `post_logout_redirect_uris` | where the browser may be sent after sign-out |
| `scopes` | `openid`, `profile`, `email`, `offline_access` |
| `backchannel_logout_uri`, `backchannel_logout_session_required` | where Tugra sends the [logout token](tokens.md#back-channel-logout), and whether the token must carry the `sid`. The address is checked against the rules for outgoing requests when the file is applied |
| `require_consent` | users have to agree before the application gets tokens for them, see [Consent](tokens.md#consent). `false` by default; not with `direct_sign_in` |
| `login_url`, `login_client` | sign in at your own application; both or neither. `login_client` is a confidential client of the same tenant, defined in the file or existing already |

The file may set `login_url`. A tenant administrator cannot do that through the API. Clients of the `system` section have none of these settings.

The API answers `409 managed_by_configuration` to a change of a config-owned object. Every change that applying makes, including releasing, is written to the audit log with the actor type `configuration`, as `config.create`, `config.update`, `config.claim` and `config.release`.

## What can be defined where

| Object | YAML | API / panel |
|---|---|---|
| Tenant and tenant settings | yes | yes |
| SMTP | yes | yes |
| Identity providers (Google, Apple, generic OpenID Connect) | yes | yes |
| Client | yes | yes |
| Permission | yes | yes |
| Role and its permissions | yes | yes |
| System client | yes | yes |
| System settings (`system.settings`) | yes | yes |
| User | no | yes |
| Role assignment to a user | no | yes |
| Initial administrator | no, environment variables | yes |

## Ownership

Every object has an owner.

- **Config-owned:** defined in the file. The API and the panel cannot change or delete it.
- **API-owned:** created through the API or the panel. The file does not touch it.
- **Released:** was in the file and has been removed from it. It can be managed like an API-owned object.

Tugra never deletes an object because it disappeared from the file. An administrator deletes it if that is wanted. Releasing is logged and audited.

A released object that nobody has changed since is claimed again if it returns to the file. An API-owned object, or a released one that has since been changed, is claimed only with `adopt: true` on that object.

### An id that is taken already

Anyone who may create roles, permissions or clients in a tenant can create an object with an `id` that the file will use later. Tugra never overwrites such an object silently. The next start stops with a message like `role auditor in acme exists and the file does not own it`, and in Kubernetes the new pods restart while the old ones keep serving. Until it is resolved the file is not applied. Decide for each object:

- The object is wanted as it is: look at it, then add `adopt: true` to the object in the file. The file then takes it over and overwrites what it holds now (name, permissions, settings). Remove `adopt` afterwards or leave it, it does nothing for an object the file owns.
- The object is not wanted: delete it through the API or the panel, or give the object in the file another `id`.

The audit log names who created the object. A tenant that you do not trust with these rights should not hold them: the rights to manage roles and clients are permissions you grant.

## Outcomes

| Situation | Result |
|---|---|
| In the file, not in the database | created |
| Changed in the file | updated |
| Editing or deleting a config-owned object through the API or panel | rejected: "managed by configuration" |
| Deleting an object that a config-owned object refers to | rejected |
| A new object added through the panel | left alone |
| `name` changed | updated |
| `id` changed | a new object is created and the old one is released |
| Removed from the file | released, not deleted |
| Released, unchanged, added back | claimed by the file again |
| The file uses the `id` of an API-owned or changed released object | startup fails with an error, unless it has `adopt: true` |
| A permission removed from a config-owned role | the role loses the permission |

## Rules

- **`id` is the key.** It never changes. `name` is only a label.
- **Lists inside an object are exact.** A role's `permissions`, and a client's `redirect_uris`, `grants` and `roles`, are applied as written. Removing an entry removes it.
- **Omitted settings use their defaults.** A config-owned object is locked as a whole.
- **Locks are per object.** You can still add clients or roles to a config-owned tenant through the API or panel.
- **References** may point to any existing object of the same tenant, whether it is in the file or not. A missing reference is an error.
- **Removing is not revoking.** A released client keeps working. To cut its access, set `disabled: true` before removing it, or delete it afterwards.
- **SMTP:** if an `smtp` block is present, it replaces what was set through the API and is locked. If not, configure SMTP in the panel or through the API. A tenant block overrides the system block.

## Security notices

`security_notices` is `on` (the default) or `off`. It is a setting of a tenant, and of the system realm in `system.settings`. With `on`, users get an email when their password, second factor or email address changes, or when someone else ends all their sessions. The messages have no link, see [Security notices](tokens.md#security-notices). Without SMTP nothing is sent. Like `mfa`, the API cannot change the value while the tenant is in the file, a key that is left out is `on`, and any other value than `on` or `off` stops startup.

```yaml
tenants:
  - id: acme
    settings:
      security_notices: off
```

## Account page

`account_page` is `on` (the default) or `off`. It is a setting of a tenant, and of the system realm in `system.settings`, but the system realm has no browser pages, so it has no effect there. With `off`, the built-in [account page](tokens.md#account-page) of the tenant answers `404`. Like `mfa`, the API cannot change the value while the tenant is in the file, a key that is left out is `on`, and any other value than `on` or `off` stops startup.

```yaml
tenants:
  - id: acme
    settings:
      account_page: off
```

## Unusual sign-ins

`suspicious_sign_in` is `off` (the default), `notify` or `step_up`, a setting of a tenant and of the system realm. See [Unusual sign-ins](tokens.md#unusual-sign-ins). Like `mfa`, the API cannot change the value while the tenant is in the file, a key that is left out is `off`, and any other value stops startup.
## SCIM email verified

`scim_email_verified` is `on` or `off` (the default). With `on`, an email address that [SCIM](guides/scim.md#email-verified-by-the-source) creates or changes counts as verified, because the identity source is authoritative for it. It is a setting of a tenant, and of the system realm in `system.settings`, but the system realm has no SCIM, so it has no effect there. Like `mfa`, the API cannot change the value while the tenant is in the file, a key that is left out is `off`, and any other value than `on` or `off` stops startup.

```yaml
tenants:
  - id: acme
    settings:
      suspicious_sign_in: notify
      scim_email_verified: on
```

## Personal access tokens

`personal_access_tokens` (`on` or `off`, the default), `personal_access_token_max_days` (0 to 3650, 365 by default, 0 for no maximum) and `personal_access_token_password_change` (`revoke`, the default, or `keep`) are settings of a tenant, see [Personal access tokens](guides/personal-access-tokens.md). The system realm cannot turn them on. The API cannot change them while the tenant is in the file, and a key that is left out is its default.

```yaml
tenants:
  - id: acme
    settings:
      personal_access_tokens: on
      personal_access_token_max_days: 90
```

## Token claims

`token_claims` is `roles_and_permissions` (the default) or `roles_only`. It is a setting of a tenant, and of the system realm in `system.settings`. With `roles_only`, tokens carry the roles and no `permissions` claim, see [Roles only](tokens.md#roles-only). Like `mfa`, the API cannot change the value while the tenant is in the file, a key that is left out is `roles_and_permissions`, and any other value stops startup.

```yaml
tenants:
  - id: acme
    settings:
      token_claims: roles_only
```

## MFA policy and system settings

`mfa` is `off` (the default), `optional` or `required`. It is a setting of a tenant, and of the system realm in `system.settings`, which takes the same keys as the settings of a tenant. [Turn on MFA](installation.md#turn-on-mfa) says what each value does and how to roll out `required`.

```yaml
system:
  settings:
    mfa: required        # for system administrators
tenants:
  - id: acme
    settings:
      mfa: optional
```

- A tenant is owned with its settings, as before: while the tenant is in the file, the API answers `409 managed_by_configuration` to a change of its settings, `mfa` included.
- A `system.settings` block replaces the settings of the system realm and locks them as a whole, like an `smtp` block. What the block leaves out has its default, so `mfa` is `off` again if you remove the key. No `adopt` is needed. When the block leaves the file, the settings stay as they are and the API can change them again.
- A value that is not `off`, `optional` or `required` stops startup.
- **Identity providers:** like SMTP. A `google`, `apple`, `microsoft` or `github` block replaces what was set through the API and is locked. When it leaves the file, it is released and stays.
- While a value is locked, only the file changes it. If everybody is locked out, edit the file and restart.

## SMTP

`system.smtp` is the server of every tenant that has none. `tenants[].smtp` is the server of one tenant.

```yaml
system:
  smtp:
    host: smtp.example.com
    port: 587                       # 587 if left out, 465 for tls
    security: starttls              # starttls (default) or tls
    username: mailer                # optional, together with password
    password: ${SMTP_PASSWORD}
    from: no-reply@example.com
    from_name: Example              # optional
    allowed_sender_domains: [example.com]   # system only, optional
```

The file is trusted, so the server can be in a private network, and a tenant can use any sender domain. `allowed_sender_domains` limits what tenant administrators can set through the API. A block replaces the settings of that tenant and locks them. When it leaves the file, the settings stay and can be changed through the API again. No `adopt` is needed. [Email (SMTP)](installation.md#email-smtp) says how Tugra connects.

## Identity providers

`tenants[].identity_providers` sets up "Sign in with Google", Apple, Microsoft and GitHub for a tenant (the [guide](social-login.md) has the steps at the providers). The system realm has none. A block is the whole definition of that provider, and the secret is part of it.

```yaml
tenants:
  - id: acme
    name: Acme
    identity_providers:
      google:
        enabled: true                   # true if left out
        client_id: 1234-abc.apps.googleusercontent.com
        client_secret: ${GOOGLE_CLIENT_SECRET}
        allow_sign_up: false            # false if left out
        additional_client_ids: []       # audiences of native apps, optional
        default_roles: [member]         # roles of a user that a sign-in creates, optional
        allowed_domains: [acme.example] # only these domains may sign in, optional
      apple:
        client_id: com.acme.services    # the Services ID
        team_id: ABCDE12345
        key_id: FGHIJ67890
        private_key: ${file:/secrets/apple-key.p8}   # the .p8 file
        additional_client_ids: [com.acme.app]        # bundle id of the iOS app, optional
      microsoft:
        client_id: 00000000-0000-0000-0000-000000000000
        client_secret: ${MICROSOFT_CLIENT_SECRET}
        tenant: organizations           # common, organizations, consumers or a directory id
        allowed_domains: [acme.example] # required for common and organizations
      github:
        client_id: Iv1.0123456789abcdef
        client_secret: ${GITHUB_CLIENT_SECRET}
      oidc:                             # generic OpenID Connect providers, by slug
        corp-entra:
          issuer: https://login.microsoftonline.com/<tenant id>/v2.0
          client_id: 00000000-0000-0000-0000-000000000000
          client_secret: ${ENTRA_CLIENT_SECRET}
          scopes: []                    # besides openid, email and profile, optional
          button_label: Acme staff      # optional
          allow_sign_up: false
          allowed_domains: [acme.example]
          link_by_email: false          # false if left out; true needs allowed_domains
          email_trust: claim            # or allowed_domains
      saml:                             # SAML 2.0 providers, by slug; no secret
        okta:
          entity_id: https://id.acme.example/t/acme/saml/okta/metadata   # the entity id of Tugra
          metadata_url: https://acme.okta.com/app/xyz/sso/saml/metadata  # or metadata_xml: "<EntityDescriptor ..."
          email_attribute: mail         # optional; the others are name_attribute and subject_attribute
          button_label: Okta            # optional
          allow_sign_up: false
          allowed_domains: [acme.example]
          email_trust: allowed_domains  # a SAML response has no verified flag
```

- `client_secret` (Google) and `private_key` (Apple) are required and take `${NAME}` and `${file:path}` references like the SMTP password. They are never printed. Google takes no `team_id`, `key_id` or `private_key`, and Apple takes no `client_secret`. A key that is not an EC P-256 key in PKCS#8 PEM, or a value that is not allowed (see [the API](management-api.md#identity-providers)), is an error at the line of the block.
- `microsoft` takes `tenant` (required) and, for `common` and `organizations`, needs `allowed_domains`. `microsoft` and `github` take `client_id` and `client_secret` (required), `enabled`, `allow_sign_up`, `default_roles` and `allowed_domains`.
- A generic provider is a key of `oidc`, its slug (3 to 32 lower case letters, digits and hyphens; not a reserved word). It needs `issuer`, `client_id` and `client_secret`, and takes `scopes`, `button_label`, `link_by_email`, `email_trust`, `allow_sign_up`, `default_roles` and `allowed_domains` as the [API](management-api.md#identity-providers) describes them. The file may turn on `link_by_email` (it is the operator), but the rule that it needs `allowed_domains` holds.
- A SAML provider is a key of `saml`, its slug. It needs `entity_id` and one of `metadata_url` and `metadata_xml`, and takes no secret. The other keys are `email_attribute`, `name_attribute`, `subject_attribute`, `button_label`, `link_by_email`, `email_trust`, `allow_sign_up`, `default_roles` and `allowed_domains`. The single sign-on address and the certificates come from the metadata; metadata whose certificates all have RSA keys under 2048 bits is an error ([upgrading](versioning.md#saml-certificates-with-short-rsa-keys)). See [SAML providers](social-login.md#saml-providers).
- Any other key is an error. In particular, no key names an endpoint: the endpoints of Google and Apple are part of the code, and those of a generic provider come from its discovery document.
- A block replaces the settings of that provider and locks them, so the API and the panel cannot change or remove them. When it leaves the file, the settings stay and can be changed through the API again. No `adopt` is needed. A changed secret updates the stored one on the next start.
- The file records `config.create`, `config.update`, `config.claim` and `config.release` events with the target type `idp` and the provider as its id.
- `tugra config check` validates the blocks and lists them as `tenant/provider`.

## Secrets

Never write secrets into the file. Reference them:

```yaml
secret: ${WEB_CLIENT_SECRET}          # environment variable
secret: ${file:/secrets/web-client}   # mounted file
```

On Kubernetes this fits Secrets and Sealed Secrets:

```
SealedSecret -> Secret -> environment variable or mounted file -> ${...}
```

A missing variable or file stops startup, and so does an empty one. A reference can stand alone or inside a longer text (`prefix-${NAME}`). The value is always text and never read again as a reference or as YAML, so it cannot change the file. Write `$${` for a literal `${`. A trailing newline of a file is removed.

In a flow list such as `[a, b]`, quote the reference (`["${NAME}"]`), because YAML reads `{` as the start of a mapping. In a block list, as in the example, this is not needed. Changing the value updates the stored secret on the next start. To rotate without downtime, list the old and new values under `secrets` and remove the old one later.

## Check the file before you deploy it

`tugra config check <file>` reads the file as the server does at startup and says whether it is valid. It needs no database and no network, and it does not read the settings `TUGRA_*`:

<!-- runnable: config expect='the file is valid' -->
```sh
tugra config check tugra.yaml
```

It reads the file with the same code as startup, so a file is wrong for both or for neither, and the message is the same. The command prints it, and so does the first log line of a server that stops:

```
tugra.yaml: the configuration file is wrong:
line 8: tenants[0] (acme).roles[1] (admin): the id is used twice
```

- **Exit code:** 0 for a valid file, 1 for an invalid one, 2 for a wrong command line. Every problem is reported at once, each with the line of the file where it is. A line ends at a line feed, a carriage return (alone or before a line feed), or the Unicode line breaks NEL, LS and PS, as in YAML, so a file with such characters can show a higher number than an editor does.
- **References:** `${NAME}` and `${file:path}` are resolved where the command runs, so give it the same variables and files as the server, or it reports them as missing. A valid file lists the names of the variables and the paths of the files that it reads. It never prints a value, and no message contains one.
- **Ownership:** it lists the objects with `adopt: true`, and the references to roles and login clients that the file does not define, which have to exist when it is applied. Whether an object of the file collides with one that was made through the API is known only to the database, so the server reports that at startup (see [Outcomes](#outcomes)).
- **In the image:** the distroless image has no shell, so run the command as the entrypoint, with the file mounted:

  ```sh
  docker run --rm -v "$PWD/tugra.yaml:/tugra.yaml:ro" -e PROVISIONER_SECRET=placeholder-placeholder-placeholder ghcr.io/tugrahq/tugra:<version> config check /tugra.yaml
  ```

  The check needs a variable present and not empty, and it checks a client secret like the server does: a placeholder for a secret needs the length of a real one (`ValidateSecret`: at least 32 characters, see the example). Use a fixed throwaway string in a pipeline, never a real secret.
- **In CI:** run it on every pull request that changes the file. For the Helm chart, `scripts/helm/config-check.sh` renders `config.inline` and checks it with the image.

`tugra version` prints the version, the commit and the version of Go that built the binary.

## How the file is applied

1. The whole file is validated, all problems at once, without ever printing a secret. Unknown keys, duplicate keys, a `version` other than 1, and wrong values are errors. If it is invalid, Tugra does not start. During a rolling update the previous version keeps running. Values that the installed version does not support yet are invalid.
2. A database lock is taken, so several replicas do not collide.
3. If the file has a `revision` lower than the one already applied, it is skipped with a warning. This stops a restarting old replica from undoing a newer file. To roll back on purpose, raise the revision.
4. All changes are applied in one transaction.
