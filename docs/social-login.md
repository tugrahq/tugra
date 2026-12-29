# Sign in with Google, Apple, Microsoft, GitHub and other OpenID Connect providers

A tenant can let people sign in with their Google or Apple account. Tugra is the OpenID Connect client of Google and of Apple. Your application never talks to them: it sends the browser to Tugra, and it gets a normal authorization code back, as for a password sign-in. This guide says how to set it up, how it behaves, and how to test it before you tell anybody.

The reasons behind the rules are in [decisions.md](decisions.md#sign-in-with-google-and-apple). The calls are in the [management API](management-api.md#identity-providers), the file format in [declarative-config.md](declarative-config.md#identity-providers).

- [What it does](#what-it-does)
- [How an application starts it](#how-an-application-starts-it)
- [Who is signed in: linking](#who-is-signed-in-linking)
- [Sign-up](#sign-up)
- [Second factor, `amr` and `idp`](#second-factor-amr-and-idp)
- [Set it up in Tugra](#set-it-up-in-tugra)
- [Google Cloud Console](#google-cloud-console)
- [Apple Developer](#apple-developer)
- [Microsoft](#microsoft)
- [GitHub](#github)
- [Generic OpenID Connect providers](#generic-openid-connect-providers)
- [Security notes](#security-notes)
- [Troubleshooting](#troubleshooting)
- [Smoke test before you announce it](#smoke-test-before-you-announce-it)

## What it does

For each tenant you can turn on Google, Apple or both. Then:

- The built-in sign-in page of the tenant has a button "Continue with Google" or "Continue with Apple" for each provider that is on.
- An application with its own sign-in screen sends the browser to the authorization endpoint with `idp_hint=google` or `idp_hint=apple`. The person goes straight to the provider.
- After the person signed in at the provider, Tugra checks the answer, finds or links the user, applies the second factor of the tenant if there is one, and continues the authorization request. The application gets a code, then tokens.

The system realm has no providers. It has no authorization endpoint.

## How an application starts it

Send the browser to the authorization endpoint as always, with one more parameter:

```
https://id.example.com/t/acme/authorize?client_id=app&redirect_uri=https%3A%2F%2Fapp.example.com%2Fcallback&response_type=code&scope=openid%20email&state=...&code_challenge=...&code_challenge_method=S256&idp_hint=google
```

- `idp_hint` is `google` or `apple`. Draw the button yourself and follow the brand rules of Google and Apple for it.
- With a usable single sign-on session of the browser, the hint changes nothing: the code is issued at once. With `prompt=login`, or a `max_age` (the session counts as too old when it is older, and `max_age=0` always), the session is not used and the person goes to the provider, see [Signing in again](#signing-in-again-promptlogin-and-max_age).
- With `prompt=none` the hint is ignored and the answer is `login_required`, as without it.
- A value that is not `google` or `apple`, a repeated parameter, or a provider that the tenant has not turned on (or not set up fully) is answered with `invalid_request` at your redirect URI.
- The hint wins over the `login_url` of the client: an application that has its own login page still reaches the provider.
- If the person cancels or something fails, the browser comes back to your redirect URI with `error` and your `state`. The errors are `access_denied`, `temporarily_unavailable` and `server_error`, see [Troubleshooting](#troubleshooting).
- An older Tugra ignores `idp_hint`, so an application can send it before every tenant has the provider.

The tokens of the sign-in say how the person signed in, see [below](#second-factor-amr-and-idp).

### Signing in again: `prompt=login` and `max_age`

When the authorization request has `prompt=login` or any `max_age` and the person goes to a provider, Tugra asks the provider for a new sign-in, as far as the provider has a way to do it. The request to the provider passes through the browser and a provider may ignore it, so Tugra checks the answer where the answer can show when the person signed in. What you get depends on the type of the provider:

| Provider | Sent to the provider | Checked in the answer |
|---|---|---|
| Generic OpenID Connect | `prompt=login` and `max_age=0` | `auth_time` of the ID token |
| Microsoft | `prompt=login` and `max_age=0` | `auth_time` of the ID token, an [optional claim](#microsoft) |
| SAML | `ForceAuthn="true"` | `AuthnInstant` of the assertion |
| Google | `prompt=select_account` | nothing: it cannot be forced |
| Apple | nothing | nothing: it cannot be forced |
| GitHub | `prompt=select_account` | nothing: it cannot be forced |

- **The check.** With `prompt=login` or `max_age=0` the provider has to say that the person signed in after Tugra sent them there. With another `max_age` the sign-in at the provider may be that old, counted from the same moment. One minute of clock difference is allowed. If the value is missing, older, or in the future, nobody is signed in: the application gets `access_denied`, and the audit event `user.sign_in` and the metric have the reason `sign_in_not_fresh`. `max_age` itself is not forwarded to any provider.
- **A provider that sends no `auth_time`.** OpenID Connect requires it in the answer to a request with `max_age`. A generic provider that leaves it out, or a Microsoft app registration without the optional claim, can still sign people in, but not for a request that asks for a fresh sign-in.
- **Google, Apple and GitHub cannot be forced.** Google documents only `none`, `consent` and `select_account` for `prompt`, so Google does not have to ask for the password; Tugra always shows the account chooser. Apple has no parameter at all. GitHub has no way either. A person with a session there may come back without typing anything. The sign-in still goes through the provider, but it does not prove that the person typed a password or used Face ID just now. The request is not refused.
- **What `auth_time` says.** When a fresh sign-in was asked and the provider is one that is checked, `auth_time` is the time the provider gave (never later than now). Otherwise it is the time the person came back to Tugra from the provider, which for Google, Apple and GitHub is not a proof of a fresh login, and for a generic, Microsoft or SAML provider may be later than the sign-in at the provider. It is never the time of an older Tugra session. After a code of the tenant's second factor it is the time of the code.
- **Step-up.** A backend that needs to be sure that a person just proved who they are must not rely on `auth_time` or on `max_age` alone for a sign-in with Google, Apple or GitHub. It checks `amr` for `mfa` (a code of the second factor of the tenant, see [below](#second-factor-amr-and-idp)) and refuses a token without it. An application that relies on `auth_time` has to send `max_age` or `prompt=login`, and to check `auth_time` itself, because a person can remove either from the address.

## Who is signed in: linking

Tugra decides who the person is when the provider's answer arrives. The rules are fixed:

1. **A person who signed in before** is found by the subject of the provider (`sub`), never by the email address. If the address changed at the provider, nothing changes here. A user who is suspended cannot sign in. The identity of a deleted user is removed, see below.
2. **A new person needs a verified address.** If the provider gives no email address, or says it is not verified, the sign-in is refused and nothing is created or linked.
3. **A user with that address exists.** The account of the person at the provider is linked to it, with no password step, except in the two cases below. The user keeps their roles, password and everything else.
   - If the user has an invitation that is still open, the verified address counts as accepting it. The user becomes active and keeps the roles that were given.
   - A suspended user is refused.
4. **Nobody has the address.** If the provider has [`allow_sign_up`](#sign-up) on, Tugra creates the user: active, address verified, no password, no roles. If it is off, the sign-in is refused.

Two accounts are never linked by address. The sign-in is refused, nothing changes, and the person [links the account on the account page](#who-is-signed-in-linking) after they signed in the usual way:

- **A user who holds any `tugra:` permission** through a role, with every provider (`account_privileged`). This also holds for an invited administrator: they accept the invitation through its link first.
- **A Google address that Google is not the authority for** (`account_exists`). Google is the authority for a `@gmail.com` address and for a Google Workspace account (the token has the `hd` claim). For any other address it checked the owner once, when the Google account was made, and the mailbox may have changed hands since; see [Google's advice](https://developers.google.com/identity/gsi/web/guides/verify-google-id-token). Such a Google account can still sign up where `allow_sign_up` is on and no user has the address.

The address of the provider is compared with the addresses of the users after the same normalization as every address in Tugra: Unicode NFKC and lower case. `Ada@Example.com` at the provider is the user `ada@example.com`.

A user who was deleted is not a user for the sign-in. If an identity of a deleted user is found (a replica of an older release leaves it behind), Tugra removes it and the person is treated as new, so rule 4 applies.

**An account whose address was never verified.** Somebody could have registered the address first with a password that only they know, and then wait for the owner to sign in with Google. So when Tugra links a provider to a user whose address is not verified, it clears the account in the same step: the password is removed, all sessions and refresh tokens end, the second factors, passkeys and enrolment codes are removed, the personal access tokens and the identities that were linked before are deleted, the unused one-time links are deleted, and the address is marked verified. The person can set a new password with the password reset. A user with a verified address is not touched, because whoever verified it held it. The audit event `identity.link` says what was cleared.

Two limits remain. A password sign-in that checked the old password a moment before the link was made can still finish and start a session in that short window; the sessions that exist when the link commits are ended, but one that starts just after is not. And access tokens that were issued before the link live until they expire (10 minutes). A backend that needs certainty checks `amr` and `idp` in the token, and keeps access tokens short.

**"Hide My Email" of Apple.** A person can give Apple's relay address (`...@privaterelay.appleid.com`) instead of their own. It matches nobody, so Tugra makes a separate account for it, if `allow_sign_up` is on. This is by design and nothing is merged. Tell people to share their real address if they want one account.

**Linking and unlinking by the user.** A user who is signed in links an account at a provider on the built-in account page (`<issuer>/account`, "Linked accounts"), and unlinks one there too. The page is the one of the [account page setting](management-api.md): where it is off, there is no self-service. The rules:

- **Proof first.** A user with a password types it with each change. A user without a password needs a sign-in that is not older than 10 minutes. Whoever has only the session of a browser that was left open cannot link or unlink.
- **Link.** The button starts the flow of the provider in link mode. Tugra asks the provider to make the person sign in again (as in the table [above](#signing-in-again-promptlogin-and-max_age); Google, Apple and GitHub cannot be forced, so linking there shows at most the account chooser and the answer is not checked for freshness with any provider). The address at the provider does not have to be the address of the user. The account at the provider must not be linked to another user: then the page says so, without saying whom. Linking does not touch the password, the sessions or the second factor, and it starts no session.
- **Same browser, same session.** The flow is bound to the browser by the cookie of the sign-in flow and to the single sign-on session that started it. Apple answers with a cross-site POST that carries no session cookie, so the session is checked at the last step, the same-site redirect, and only then is the account linked. If the session ended or is another one by then, nothing is linked.
- **Unlink.** The last way to sign in cannot be unlinked: a user with no password and no other linked account is told to link another account first. One shared function decides this, `directory.RequireOtherSignInMethod`, which counts the password and the linked accounts (other ways to sign in are counted there as they are added).
- **Notice.** Both changes send the user the security notice by email (no link in it, and nothing of the account at the provider), if the tenant sends notices. The audit events are `identity.link` and `identity.unlink` with `self: true`.

An administrator unlinks one in the panel (the user page, "Linked accounts") or with the [API](management-api.md#linked-identities). Unlinking does not end sessions: end them on the same page if needed. There is no management call that links.

## Sign-up

`allow_sign_up` is a setting of each provider of each tenant, `false` by default.

- **Off:** only a person who already has an account (or an open invitation) with the same verified address can sign in.
- **On:** anybody with a verified Google or Apple account gets an account in the tenant at their first sign-in, with no roles.

There is no cap on the number of users that sign-up creates in a tenant. What bounds it is the [rate limits](#security-notes) of the endpoints and the need for a real, verified Google or Apple account for each user. Watch the audit events `user.create` with `via: social` if you leave sign-up on, and turn it off if they are not what you expect.

**Roles of new users.** `default_roles` is a list of role ids (at most 20). A user that a sign-in with the provider creates gets these roles in the same transaction, and nobody else does: a user that exists, or that the sign-in links to, keeps the roles it has. The roles have to exist when the list is saved. A role that was deleted since is skipped, so a sign-up does not fail for it. Through the API a caller can list only roles that the caller could assign to a user (a role with a `tugra:` permission needs the same permission). The configuration file is the owner's own authority and has no such limit, but its roles have to exist in the file or in the tenant.

Tugra has no other self-registration. Turn this on only if your application is meant to be open to anybody with such an account, and decide in the application what a user without roles may do.

## Allowed domains

`allowed_domains` is a list of domains (at most 50, lower case, such as `acme.example`). With a list, every sign-in with the provider has to pass it, for new users and for existing ones, in the browser flow and in the [native sign-in](#native-apps-sign-in-with-an-id-token):

- The address has to be verified, and its domain has to be in the list as written. A subdomain does not match its parent (`mail.acme.example` is not `acme.example`), and a parent does not match a listed subdomain.
- At Google the `hd` claim of the token, the Workspace domain of the account, has to be in the list too. A token without `hd` is a consumer account and is refused: the address alone does not say who controls the domain.
- At Apple the address is the only thing there is. The relay address of "Hide My Email" (`privaterelay.appleid.com`) matches nothing unless you list that domain, so those people are refused.

A refused sign-in is `domain_not_allowed` in the audit log and the metric, and the application gets `access_denied`. Linking an account on the account page does not check the list, but the next sign-in with that account does. An empty list means no limit.

## Second factor, `amr` and `idp`

The [second factor](tokens.md#second-factor) of the tenant still applies. Tugra does not trust what Google or Apple did to sign the person in.

- Policy `off` or `optional`, and the user has no factor: the sign-in is complete after the provider.
- The user has a factor: the page asks for the code after the provider.
- Policy `required` and no factor yet: the page leads to the set-up. The verified address from the provider counts as the proof that an enrolment code would give, so the person is not asked for a code that was sent to the address they just proved.

The access token and the ID token have the claim `amr`: `["fed"]`, or `["fed", "otp", "mfa"]` after a code. `fed` is an extension: RFC 8176 has no value for a sign-in at another provider. The claim `idp` is `google` or `apple`. A refresh repeats both. A backend that wants a second factor still checks for `mfa`. See [tokens.md](tokens.md#access-token-claims).

```json
{
  "iss": "https://id.example.com/t/acme",
  "sub": "0d6f6f0a-2a52-4a3f-b3b0-5d3f0a1fd9c1",
  "amr": ["fed"],
  "idp": "google"
}
```

## Native apps: sign in with an ID token

A mobile app can use the SDK of Google or Apple and let the user choose an account in a system dialog. The SDK gives the app an **ID token**. The app sends it to **your backend**, and your backend sends it to Tugra, which checks it and returns tokens. The user needs no browser and no redirect.

```
app -> SDK of Google/Apple -> ID token -> your backend -> Tugra -> tokens
```

Only a backend may call Tugra here: the call is part of the [direct API](tokens.md#direct-api) and needs a confidential client with the `direct_sign_in` grant. A public client is not supported, see [decisions.md](decisions.md#native-id-token-exchange).

**1. Settings.** Add the audiences of your apps to the provider (panel, API or file): `additional_client_ids`. At Google these are the Android and iOS client ids, at Apple the bundle id of the iOS app. The ID token has to be for `client_id` or one of them.

**2. Get a nonce.** Your backend asks for one for each sign-in and gives it to the app:

```bash
curl -u "$CLIENT_ID:$CLIENT_SECRET" -H 'Content-Type: application/json' \
  -d '{"provider": "google"}' https://auth.example.com/t/acme/sign-in/social/nonce
# {"nonce": "q3...", "expires_in": 300}
```

The nonce is valid for 5 minutes and for one use, and only for this client and this provider.

**3. The app asks the SDK for a token with the nonce.** Google puts the nonce in the token as it is. Apple wants the SHA-256 of it, and Tugra accepts the hash in lowercase hex, or the nonce itself.

iOS (Apple):

```swift
let request = ASAuthorizationAppleIDProvider().createRequest()
request.requestedScopes = [.fullName, .email]
request.nonce = sha256Hex(nonce)          // lowercase hex
// after the sign-in: String(data: credential.identityToken!, encoding: .utf8)
// credential.fullName is sent only the first time: send it as "name"
```

Android (Google, Credential Manager):

```kotlin
val option = GetGoogleIdOption.Builder()
    .setServerClientId(WEB_CLIENT_ID)     // the client_id of the tenant, or one of additional_client_ids
    .setNonce(nonce)                      // as Tugra gave it
    .build()
// after the sign-in: GoogleIdTokenCredential.createFrom(result.credential.data).idToken
```

iOS with Google works the same way: `GIDSignIn.sharedInstance.signIn(withPresenting:hint:additionalScopes:nonce:)` and `user.idToken?.tokenString`.

**4. Your backend sends the token to Tugra:**

```bash
curl -u "$CLIENT_ID:$CLIENT_SECRET" -H 'Content-Type: application/json' \
  -d '{"provider": "apple", "id_token": "eyJ...", "nonce": "q3...", "name": "Ada Lovelace", "ip": "203.0.113.7"}' \
  https://auth.example.com/t/acme/sign-in/social
```

`name` is optional and only for Apple (it sends the name once, unsigned): Tugra cuts it to 200 characters, removes control characters and uses it only for a user it creates. `ip` is the address of the end user, as at the password sign-in, optional and used for the rate limit. `audience` is optional, as at the password sign-in. The answer is the same as the one of `/sign-in`: tokens, or `{"status": "mfa_required", "challenge": "..."}` that your backend completes at `POST <issuer>/sign-in/mfa`.

The same rules as the browser flow apply: linking by a verified address, `allow_sign_up`, the cleanup of an unverified account, the second factor, `amr` `["fed"]` and `idp`. The token is accepted once: Tugra keeps its hash until it expires.

| Status and `error` | Meaning |
|---|---|
| `400` `invalid_request` | Missing or too long field, unknown provider. |
| `400` `invalid_nonce` | No such nonce, or it is used, expired, or for another client or provider. Ask for a new one. |
| `401` `invalid_client` | Client authentication failed. |
| `401` `invalid_id_token` | Signature, issuer, audience, `azp`, expiry, nonce or replay check failed. The reason is the same for all. |
| `403` `email_missing`, `email_not_verified`, `sign_up_disabled`, `domain_not_allowed`, `account_exists`, `access_denied` | The linking rules said no, as in the browser flow. With `account_exists` a user with the address exists and is not [linked by address](#who-is-signed-in-linking): the person signs in another way and links the account. |
| `409` `provider_disabled` | The tenant has no enabled provider of this name. |
| `429` `too_many_attempts` | Rate limit; see `Retry-After`. |
| `503` `provider_unavailable` | The keys of the provider could not be fetched. The nonce is not used up: retry. |

Audit: `user.sign_in` with `via: social`, `idp` and `client`; failures have a `reason`, see [audit.md](audit.md). Metric: `tugra_social_native_sign_ins_total`.

## Apple notifications

Apple tells Tugra when a person stops using Sign in with Apple with your app (**Settings, Apple ID, Sign in with Apple, Stop using Apple ID**), deletes the Apple account, or turns the private email relay off or on. Tugra reads these messages at

```
<public url>/t/<tenant>/login/social/apple/notifications
```

The panel (**Settings, Sign-in providers**) and the `notification_url` of the API show the exact address. Enter it at Apple as the **Server-to-Server Notification Endpoint** of the primary App ID, see [Apple Developer](#apple-developer). The address needs no other setting. It works for a tenant that has set Apple up, also while the provider is turned off.

What happens:

| Event | Result |
|---|---|
| `consent-revoked`, `account-delete` | The Apple account is unlinked from the user. The sessions and refresh tokens that were started with Apple end, so the access tokens stop being renewed. Sessions started with a password stay. The user gets a [security notice](tokens.md#security-notices). If Apple was the only way the user could sign in, the user is **suspended, not deleted**: an administrator decides what to do with the account. |
| `email-disabled`, `email-enabled` | Only the audit log has them. The address of the account is not changed. |

Details that matter:

- The message is a token that Apple signed. Tugra verifies the signature with the keys of Apple, the issuer, the audience (the Services ID, or one of the additional client ids) and the age (at most 24 hours). Everything else is answered with `400` and no text. A well-formed signed event is always answered with `200`, also for a person that Tugra does not know.
- Each event is used once: the `jti` is kept in the database for a day, so a copy that is sent again changes nothing, on every replica. An event for an account that was linked again after the event is ignored.
- If Tugra cannot do the work, it answers `500` or `503` and Apple tries again.
- The rate limit is 600 requests in 5 minutes per address and 3000 per tenant (`429`).
- Audit: `idp.notification`, `identity.revoke` and, for a suspension, `user.state_set`, see [audit.md](audit.md). Metric: `tugra_social_notifications_total`.

## Set it up in Tugra

You need the credentials of the provider first, see the two sections below. Register the **redirect address** of the tenant at the provider. It is

```
<public url>/t/<tenant>/login/social/google/callback
<public url>/t/<tenant>/login/social/apple/callback
```

where `<public url>` is `TUGRA_PUBLIC_URL`. The panel and the API show the exact address: **Settings, Sign-in providers** has it with a Copy button, and the `redirect_uri` of the API answer is the same text. It is never made from the request. The address has to be the one that the browser reaches, so it must be an address that the person's browser can open, with `https` (Apple accepts nothing else).

Then choose how to keep the settings.

**In the panel.** Open the tenant, then **Settings, Sign-in providers**. For each provider: Set up, fill the fields, Save. The client secret and the private key are write only: after saving the panel says "Stored" and never shows them again. To change a field and keep the secret, leave the secret empty. If you change the client ID (or for Apple the Team ID or Key ID), enter the secret again. Turning "Offer Sign in with ..." off keeps the settings and hides the button, and the hint is refused.

**With the API.** `PUT /api/v1/tenants/acme/identity-providers/google`, see the [management API](management-api.md#identity-providers).

**In the configuration file**, next to the rest of your installation. A provider that the file defines is locked: the panel and the API show it but cannot change it.

<!-- runnable: config file=social-login.yaml -->
```yaml
version: 1
tenants:
  - id: acme
    name: Acme
    identity_providers:
      google:
        enabled: true
        client_id: 1234567890-abcdefg.apps.googleusercontent.com
        client_secret: ${GOOGLE_CLIENT_SECRET}
        allow_sign_up: false
      apple:
        enabled: true
        client_id: com.example.acme.signin     # the Services ID
        team_id: ABCDE12345
        key_id: FGHIJ67890
        private_key: ${APPLE_PRIVATE_KEY}      # the .p8 file; ${file:/secrets/apple-key.p8} works too
        allow_sign_up: false
```

The secrets are encrypted in the database with `TUGRA_ENCRYPTION_KEY`, like the SMTP password. Check the file without a database with `tugra config check`.

**Network.** Tugra sends requests to these hosts, over HTTPS, so allow them if your network blocks outbound traffic (a firewall, a Kubernetes `NetworkPolicy`, a proxy; Tugra honors `HTTPS_PROXY`):

| Provider | Hosts |
|---|---|
| Google | `accounts.google.com`, `oauth2.googleapis.com`, `www.googleapis.com` |
| Apple | `appleid.apple.com` |

With the [Helm chart](../charts/tugra/README.md#network-policy) and `networkPolicy.enabled`, set `networkPolicy.egress.https.ports=[443]`: the policy blocks these hosts otherwise.

The browser also goes to the provider's own pages. The addresses are in the code and cannot be changed by a setting.

## Google Cloud Console

You need a Google account. These are the steps of the console today. The names change now and then; what you need is a Web application OAuth client.

1. Open the [Google Cloud Console](https://console.cloud.google.com/) and create a project, or choose one. Use one for your organization, not a personal one.
2. Go to **APIs & Services, OAuth consent screen** (or **Google Auth Platform**). Choose the user type: **External** for anybody with a Google account, **Internal** only if your organization uses Google Workspace and only its members sign in.
3. Fill in the app name, a support email, and the authorized domain of your site (the domain of `TUGRA_PUBLIC_URL`).
4. The scopes are `openid`, `email` and `profile`. They are the basic scopes: no verification of the app by Google is needed for them.
5. **Publish the app** (status "In production"). In status "Testing" only the listed test users can sign in. Everybody else gets an error from Google.
6. Go to **APIs & Services, Credentials, Create credentials, OAuth client ID**. The application type is **Web application**.
7. Under **Authorized redirect URIs** add the redirect address of the tenant: `https://id.example.com/t/acme/login/social/google/callback`. Add one for each tenant that uses this client. Google compares it exactly, character by character, so a trailing slash or `http` instead of `https` fails. You need no authorized JavaScript origin.
8. Create. Copy the **client ID** and the **client secret**. Enter them in Tugra as above.

One OAuth client can serve many tenants if each one's address is registered. Use a separate client for each environment (test and production).

## Apple Developer

You need an [Apple Developer Program](https://developer.apple.com/programs/) membership. Apple accepts only a real domain with `https`: no `localhost`, no IP address. Sign in at [developer.apple.com](https://developer.apple.com/account) and open **Certificates, Identifiers & Profiles**.

1. **App ID.** Under **Identifiers**, add an **App IDs** identifier of type App (any bundle ID you own, for example `com.example.acme`), and turn on the capability **Sign in with Apple**. If the app is a website only, you still need this App ID: it is the "primary" ID of the next steps.
   Optional but recommended: in the configuration of this App ID, under **Sign in with Apple**, **Edit**, set the **Server-to-Server Notification Endpoint**: the notification address of the tenant, for example `https://id.example.com/t/acme/login/social/apple/notifications`. It is optional, but without it a person who stops using Sign in with Apple stays linked here until they sign in again. Apple takes one address for each App ID, so tenants that share an App ID cannot all receive notifications: use an App ID for each tenant that needs them. See [Apple notifications](#apple-notifications).
2. **Services ID.** Under **Identifiers**, add a **Services IDs** identifier, for example `com.example.acme.signin`. This identifier is the **client ID** in Tugra. Open it, turn on **Sign in with Apple**, and choose **Configure**:
   - **Primary App ID:** the App ID of step 1.
   - **Domains and Subdomains:** the host of `TUGRA_PUBLIC_URL`, for example `id.example.com`, without `https://`.
   - **Return URLs:** the redirect address of the tenant, for example `https://id.example.com/t/acme/login/social/apple/callback`. Add one for each tenant. Apple compares it exactly. You may have to save in two steps, and Apple may ask you to verify the domain with a file: follow what the page says, and serve the file under `/.well-known/` as it asks (for example with your reverse proxy).
3. **Key.** Under **Keys**, add a key, name it, turn on **Sign in with Apple**, choose **Configure**, and pick the primary App ID. Register, then **download the `.p8` file**. Apple lets you download it **once**: keep it in your secret store. The page shows the **Key ID** (ten characters).
4. **Team ID.** It is shown at the top right of the account page, and under **Membership details** (ten characters).
5. In Tugra: Services ID is the **client ID** (shown as "Services ID" in the panel), then Team ID, Key ID, and the whole text of the `.p8` file from `-----BEGIN PRIVATE KEY-----` to `-----END PRIVATE KEY-----` as the private key.
6. **Mail to relay addresses.** A person who chose "Hide My Email" gets mail through Apple's relay, and Apple forwards only mail from senders that you registered. If your tenant sends mail (invitations, password resets, security notices), register the sending domain or address: **Certificates, Identifiers & Profiles, Services, Sign in with Apple for Email Communication, Configure**. Add the domain of the sender address that your SMTP settings use, and set up SPF for it as the page asks. Without this, mail to such a person is dropped by Apple, and Tugra does not see it.

Tugra makes the client secret that Apple wants as a short-lived token from the `.p8` key each time it is needed. There is nothing to renew. If you revoke the key at Apple, sign-ins fail until you give Tugra a new key.

## Microsoft

"Sign in with Microsoft" is a fixed provider: its key is `microsoft`, and the hosts are part of the code (`login.microsoftonline.com`). It takes personal Microsoft accounts and work or school accounts (Microsoft Entra ID). Use it instead of a generic provider when you want both kinds, or any directory. For one directory, the generic provider and the [Entra ID guide](guides/entra-id.md) work too.

At [entra.microsoft.com](https://entra.microsoft.com), under **App registrations**, add a registration:

1. **Supported account types:** pick what the `microsoft_tenant` setting below says.
2. **Redirect URI:** platform **Web**, and the address of the tenant: `https://id.example.com/t/acme/login/social/microsoft/callback`.
3. **Certificates & secrets:** add a client secret. Copy its **value** once.
4. **Token configuration:** add the optional claims `xms_edov` and `auth_time` to the **ID** token. Without `xms_edov`, no address of a work account counts as verified (see below). Without `auth_time`, a request with `prompt=login` or `max_age` cannot sign in with Microsoft (see [Signing in again](#signing-in-again-promptlogin-and-max_age)).
5. In Tugra: the **Application (client) ID** is the `client_id`, the secret value is the `client_secret`, and `microsoft_tenant` is one of:
   - `organizations`: work and school accounts of any directory.
   - `consumers`: personal accounts only.
   - `common`: both.
   - the id of one directory (lower case): only that directory.

Rules that differ from Google:

- **An email address of a work account is not proof of ownership.** The administrator of a directory sets the address of its users to anything, also to an address at a domain that the directory does not own. Tugra counts the address as verified only if the token says `email_verified`, or `xms_edov` (the directory proved that it owns the domain), or if the account is a personal one (Microsoft verifies those). Otherwise the address is unverified: an existing user is not linked by it and a new user is not created.
- **`common` and `organizations` need `allowed_domains`.** A tenant that lets any directory in has to say which domains it trusts. Tugra refuses to save the settings without them. For one directory or `consumers` the list is optional.
- **The directory is checked in the token.** The issuer of the token is `https://login.microsoftonline.com/<tid>/v2.0` with the `tid` of the token itself, and Tugra checks `tid` against `microsoft_tenant`: `organizations` refuses the personal tenant, `consumers` accepts only it, and a directory id accepts only itself. The keys always come from one fixed address.
- **The identity is `sub`**, which Microsoft makes per application. Do not reuse one registration for two Tugra installations and expect the identities to match.
- **Browser only.** The native sign-in takes Google and Apple only.

## GitHub

"Sign in with GitHub" is a fixed provider: its key is `github`, and the hosts are `github.com` and `api.github.com`. GitHub speaks OAuth 2.0, not OpenID Connect: there is no ID token. Tugra uses the authorization code with PKCE, then asks the API for the user (`GET /user`) and the addresses (`GET /user/emails`). The access token is used for these two calls and is not stored.

At [github.com/settings/developers](https://github.com/settings/developers) (or in the settings of an organization) add an **OAuth App**:

1. **Authorization callback URL:** `https://id.example.com/t/acme/login/social/github/callback`. A GitHub OAuth App has one callback URL: use one app for each tenant, or a GitHub App with several.
2. Generate a **client secret**. Copy it once.
3. In Tugra: the **Client ID** is the `client_id`, and the secret is the `client_secret`.

Rules:

- **The identity is the numeric user id**, never the login name. A person can rename the account, and the old name can go to somebody else. Tugra keeps the user when the name changes.
- **Only a verified primary address counts.** Tugra takes the address that GitHub marks `primary` and requires `verified`. If the primary address is not verified, or the token cannot read addresses, or there is no primary address, a person who has no identity here is refused. A person who signed in before keeps signing in by the id.
- Sign-up, `default_roles`, `allowed_domains`, the second factor and linking work as for Google. `additional_client_ids` is not allowed. The native sign-in takes Google and Apple only.

## Generic OpenID Connect providers

Besides the four fixed providers a tenant can offer up to 10 providers that speak OpenID Connect: Microsoft Entra ID, Okta, Keycloak and others. Each has a **slug** of the administrator's choice, for example `entra`, which takes the place of `google` in the redirect address, in `idp_hint` and in the `idp` claim. Step-by-step guides: [Entra ID](guides/entra-id.md) and [Keycloak](guides/keycloak.md).

You give Tugra the `issuer`, the `client_id` and the `client_secret`. Tugra reads the endpoints from `<issuer>/.well-known/openid-configuration`: the document has to name exactly the issuer that you set. No setting names an endpoint. A tenant administrator cannot make Tugra call a private address: every request goes through the [egress rules](installation.md#outgoing-requests), and the operator can allow more hosts with `TUGRA_OUTBOUND_ALLOWED_HOSTS`. The panel and `POST .../identity-providers/{provider}/test` try the issuer and answer with a class of failure only.

What is the same as for Google and Apple: PKCE and a nonce on every flow, the sign-in page button, `idp_hint`, sign-up (`allow_sign_up`, `default_roles`), `allowed_domains`, the second factor, linking on the account page. What is different:

- **Browser only.** The [native sign-in](#native-apps-sign-in-with-an-id-token) takes Google and Apple only.
- **Signatures.** RS256, ES256 and PS256. Any other algorithm, `none` included, is refused. The keys are cached for 15 minutes (the `Cache-Control` of the provider counts, between 1 minute and 1 hour). A token with an unknown `kid` makes one new request a minute at most.
- **Verified address.** The ID token has to say `email_verified: true`, or `xms_edov: true` (Entra ID) where `email_verified` is missing. With `email_trust: allowed_domains` an address of one of the `allowed_domains` counts as verified, for a provider that says neither. That setting says that the directory of the provider is authoritative for those domains.
- **The button** has the `button_label` of the provider, or its slug.
- **Linking by address is off.** If the verified address of the person belongs to a user that exists (active, or invited), the sign-in is refused with the reason `account_exists`: an administrator of a tenant can point a provider at any server, so the address alone proves nothing. The person signs in the usual way and links the account on the account page, which proves the account. With `link_by_email` the provider links by address instead. It needs `allowed_domains`. Changing any setting of a provider needs [every `tugra:` permission](management-api.md#settings-that-need-every-permission). A user who holds any `tugra:` permission through a role is never linked by address, whatever the setting (`account_privileged`); this is the same for [every provider](#who-is-signed-in-linking). A person who has linked once always signs in with that identity.
- **The issuer is part of the identity.** A link keeps the issuer it was made at. If the issuer of the provider changes later, for example because the provider was deleted and created again under the same slug, a sign-in with such an identity is refused (`issuer_changed`). The API refuses to change the issuer of a provider that has identities.
- **Metrics** count all generic providers as `oidc`.

## SAML providers

A tenant can offer up to 10 SAML 2.0 identity providers: Microsoft Entra ID, AD FS, Okta and others. Tugra is the service provider. The slug takes the place of `google` in `idp_hint`, the `idp` claim and the audit events, like a generic OpenID Connect provider.

You give Tugra an entity id of your choice (`client_id`) and the metadata of the identity provider, as an address or as pasted XML. You give the identity provider the entity id and the assertion consumer service address `https://<issuer>/t/<tenant>/login/saml/<slug>/acs` (the API shows it as `acs_url`). What is different from OpenID Connect:

- **Signed assertions only.** The response or the assertion has to carry a signature of one of the certificates in the metadata. An unsigned one, a SHA-1 one, a response with two assertions, a response without `InResponseTo`, `Destination` or an audience restriction, and a response for another request are refused. Encrypted assertions, single logout and the artifact binding are not supported.
- **Sign-in starts at Tugra.** The request id is kept with the state, and RelayState is the state token. A response that is not an answer to a request of this browser is refused. Sign-in that starts at the identity provider is not supported.
- **Cross-site POST.** The browser posts the response to Tugra, so the cookie of the start does not come with it. As with Apple, the response ends at a ticket and the browser has to show the cookie at the second step.
- **Replay.** The id of every assertion is kept until it expires, in the database. The same assertion twice is refused (`assertion_replayed`).
- **Certificates.** The metadata may list several certificates, and any of them may sign, so a rollover needs no downtime. An RSA key has to have at least 2048 bits, as for OpenID Connect: a certificate with a shorter key is left out, and metadata with no other one is refused. Metadata that has a `validUntil` in the past is not used and sign-in is unavailable until it is fetched again. Metadata from an address is fetched again after 12 hours, before a sign-in, and a failure keeps the stored copy. The metadata of an identity provider does not have to be signed.
- **Address.** A SAML response has no verified flag, so the address counts as unverified unless the administrator lists `allowed_domains` and sets `email_trust: allowed_domains`. Linking by address, and the rules of `account_exists`, `account_privileged` and `issuer_changed`, are those of generic providers. The entity id of the identity provider is the issuer of a link.
- **Attributes.** The address is read from `email_attribute`, else from an email-format NameID, else from the usual attribute names (`email`, `mail`, the Microsoft claim). The name likewise. The subject is the NameID, or `subject_attribute`.
- **Metrics** count all SAML providers as `saml`.
- **Metadata of Tugra.** `GET <issuer>/saml/<slug>/metadata` is the metadata of Tugra as a service provider: the entity id, the assertion consumer service with the POST binding and `WantAssertionsSigned`. It is public and has no secret, and it exists as soon as the provider is saved, also while it is turned off. Import it at the identity provider, or enter the two addresses by hand. Requests are not signed, so there is no certificate in it.
- **Guides** for [Microsoft Entra ID](guides/saml-entra-id.md) and [AD FS](guides/saml-adfs.md).

## Security notes

- A sign-in links or creates an account only with an address that the provider says is verified. Google verifies the addresses of its accounts. Apple does too, and sends the verified flag as a string or a boolean, which Tugra reads both ways.
- Trust the provider for the identity: a person who controls the Google account of an address can sign in as the user with that address. If that is not acceptable for a tenant, leave the provider off for it.
- The browser that starts a sign-in is the only one that can finish it. Apple answers with a cross-site POST, which a cookie does not travel with, so Tugra ends the flow with a second step: a redirect to the last step, which needs the cookie of the start. A `Lax` cookie also travels with a cross-site top-level GET, so the step is not safe because it is "same-site". It is safe because the cookie has a random name for each flow and holds a random value, and the last step compares its hash with the hash in the ticket. A callback loaded in another browser signs nobody in. The cookie is deleted when the flow ends, also when it fails.
- The state, the nonce and the PKCE verifier are used once. The ID token is checked for signature (RS256 with a key of the provider), issuer, audience, expiry and nonce.
- The name that Apple sends at the first sign-in is not signed. Tugra uses it only as the display name of a user it creates, never to find or link a user.
- The secrets are encrypted at rest, never shown again and never in the logs or the audit log. Audit events of a sign-in have no address or subject of the person.
- The endpoints of Google and Apple are part of the code. No setting, API field or file key can point Tugra at another host, so a tenant administrator cannot make Tugra call an address of their choice.
- Rate limits protect the start, the callback and the last step: each allows 120 requests in 5 minutes per address, as the password page does (the start also has a limit for the whole tenant). A limited request gets a page with `429` (or `temporarily_unavailable` at your application).
- Audit: `user.sign_in` with `via: social`, `identity.link`, `identity.unlink` (also `self: true`, by the user), `idp.update`, see [audit.md](audit.md). Metrics: `tugra_social_sign_ins_total` and `tugra_idp_request_duration_seconds` ([installation.md](installation.md#metrics)).

## Troubleshooting

An error before the state is known (the page of Tugra) shows "Cannot sign in" and a status. An error after it goes back to the place the person came from, with a fixed text: the sign-in page of the request ("Sign-in with Google did not work. Try again or use another way."), or your redirect URI with an `error`.

| What you see | Meaning and what to do |
|---|---|
| Google: `Error 400: redirect_uri_mismatch` | The redirect address is not registered at Google, or differs. Copy it from the panel, register it exactly. Check `TUGRA_PUBLIC_URL`. |
| Google: `Access blocked: This app's request is invalid` or "app is being tested" | The consent screen is not published, or the person is not a test user. Publish it. |
| Apple: `invalid_request`, "Invalid redirect_uri" or "invalid domain" | The domain or return URL is not in the Services ID, or the Services ID is not linked to the primary App ID. |
| `error=access_denied` at your application | The person cancelled, or the provider gave no verified address, or sign-up is off and the person has no account, or the user is suspended, or the browser check failed. The audit log has the `reason`. |
| `error=temporarily_unavailable` | The provider did not answer in time, or an address is rate limited. Try again. Check the network to the hosts above. |
| `error=server_error` | Tugra could not finish. Look at the log. |
| `error=invalid_request`, "idp_hint names a provider that is not available" | The tenant has not set up or turned on that provider, or the value is wrong. |
| "Cannot sign in", `400`: "This sign-in is not valid or has expired" | The state is unknown, used or older than 10 minutes (for example, the person used the Back button or waited). Start again from the application. |
| "Cannot sign in", `429` | Too many attempts from the address. Wait a few minutes. |
| The same person gets a second account | They shared a different address with the provider (Apple "Hide My Email", or another Google account). Ask them to use the first one, or set the right address on the account. |
| A first sign-in is refused though the person has a Google account | The account has no verified address, or `allow_sign_up` is off and no user has that address. |
| Apple does not seem to send notifications | Check that the notification address is entered at the primary App ID and answers over `https`. The metric `tugra_social_notifications_total` and the `idp.notification` events of the tenant show what arrives: `invalid` with the reasons `token_invalid` (wrong Services ID or additional client id) or `provider_not_set_up` (no Apple settings in this tenant). |
| Sign-in works but no mail reaches an Apple user | The sender domain is not registered for Apple's relay, see [Apple Developer](#apple-developer), step 6. |

The audit log of the tenant has `user.sign_in` with `via: social`, `idp`, and for a failure a `reason`. The reasons are `state_invalid`, `binding_failed`, `provider_denied`, `provider_unavailable`, `token_invalid`, `email_missing`, `email_not_verified`, `sign_up_disabled`, `user_not_usable`, `domain_not_allowed`, `sign_in_not_fresh` and `mfa_failed` (a wrong second-factor code, or too many tries). A request that the rate limit refuses leaves no audit event, so that a flood cannot fill the log; it is counted in the metric. When a link cleared an account whose address was not verified, the audit event `session.end` has the reason `account_cleaned`. The metric `tugra_social_sign_ins_total{provider,result}` counts the sign-ins by the same reasons and also has `rate_limited`.

## Smoke test before you announce it

Test with real accounts. The automated tests use a fake provider and prove the behavior of Tugra, not your registration at Google or Apple.

1. Tugra is reachable at `TUGRA_PUBLIC_URL` over `https`, and the panel shows the redirect address of the tenant with that host.
2. The redirect address is registered at the provider (Google: Authorized redirect URI; Apple: Return URL of the Services ID, with the domain).
3. The provider is saved and turned on. Open the sign-in page of the tenant (`<issuer>/authorize?...` of a test client). The button is there.
4. **A new person, with sign-up off.** Sign in with a Google account that has no user. The application gets `access_denied`, and the audit log says `sign_up_disabled`.
5. **A person that exists.** Create a user with the address of your real Google account and verify it, or give it a password and verify the address. Sign in with Google: you reach the application, and the user page shows the linked account. The ID token has `amr` `["fed"]` and `idp` `google`.
6. **Sign-up on.** Turn `allow_sign_up` on, sign in with another real account, and see the new user (no roles, or the `default_roles`). With `allowed_domains` set, an account of another domain gets `access_denied` and the audit reason `domain_not_allowed`.
7. **Apple**, the same, with a real Apple ID. Check both choices on Apple's page: sharing the real address and "Hide My Email". The second makes a separate account, as described above.
8. **Second factor.** If the tenant uses one, sign in again with a person that has a factor: the page asks for the code after the provider.
9. **Link and unlink.** Sign in with a user that has a password, open `<issuer>/account`, link the other provider with the password, and sign in with it. Unlink it on the same page. A user that has no password and no other account is refused with a clear message. Then sign in again with the first provider: the account is linked again.
10. Check the metrics and the audit log: `tugra_social_sign_ins_total{result="success"}` rose, and there are no `provider_unavailable` or `token_invalid`.
11. Remove the test users, or keep them with no roles.

When the checks pass, tell the teams that use the tenant that `idp_hint` works.
