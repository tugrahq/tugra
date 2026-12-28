# Sign-in and tokens

## Two ways to sign users in

### Direct API

```
browser -> your backend -> Tugra
```

Your application renders its own forms. Your backend sends the credentials to Tugra and receives tokens. There are no redirects.

- Only a confidential client with the `direct_sign_in` grant can call it.
- The response either contains tokens or a challenge naming the next step, such as a second factor. New challenge types can be added without breaking the API.
- The backend forwards the end user's IP address in the `ip` field of the request, otherwise rate limiting sees only the backend. Tugra accepts it only from clients with the `direct_sign_in` grant, and a request without it is limited per account only.

```bash
curl -u "$CLIENT_ID:$CLIENT_SECRET" -H 'Content-Type: application/json' \
  -d '{"login": "ada@acme.com", "password": "..."}' https://auth.example.com/t/acme/sign-in
```

`POST <issuer>/sign-in` takes a JSON body with `login`, an email address or a username, and `password`. The client authenticates with HTTP Basic, as at the token endpoint, and with the same [limits of client authentication](#authorization-code-grant): only wrong secrets count, per client and per IP address of the backend, and over the limit the answer is `429` `too_many_attempts` with `Retry-After`. A successful sign-in creates a session and answers `200`:

```json
{ "status": "authenticated", "access_token": "eyJ...", "token_type": "Bearer", "expires_in": 600 }
```

The same client can also sign in a user with an ID token of Google or Apple that a mobile app got from the SDK of the provider: see [native apps](social-login.md#native-apps-sign-in-with-an-id-token).

A client has to check `status`. Other values name a next step, see [Second factor](#second-factor), and the response then carries what the next request needs and no tokens. A client that does not know a status treats it as a failure.

`POST <issuer>/sign-out` with `{"session_id": "..."}`, the `sid` claim of an access token, ends that session and answers `204`. The client has to be the one that opened the session, and ending a session that does not exist or has ended is not an error. `POST <issuer>/change-password` with `login`, `password` and `new_password` replaces a password the user knows, answers `204` and ends all of the user's sessions. A user who has a [second factor](#second-factor) also sends `code`. `POST <issuer>/password-reset` sends a link for a forgotten password, see [Password reset](#password-reset). All need the same client authentication.

### Second factor

A user can have one second factor: a time-based one-time password (TOTP, RFC 6238) from an authenticator app. All endpoints below are called by the backend with the same client authentication as `sign-in`, answer with `Cache-Control: no-store`, and work for tenants and for the system realm (`/system/...`) alike. The `ip` field of `sign-in` counts for the password only: codes are limited per user, see below.

**When a code is asked for.** After the password is right, `sign-in` looks at the user:

| The user | The tenant policy | `sign-in` answers |
|---|---|---|
| has a confirmed factor | any | `mfa_required` |
| has none | `required` | `mfa_enrollment_required` |
| has none | `off` or `optional` | the tokens |

The policy is a tenant setting, and the system realm has its own. It is `off` for every tenant and for the system realm, and nothing sets it yet: the management API gets the setting in a later release. So no sign-in asks for a second factor until a user has one, and no user can set one up through these endpoints while the policy is `off`. A wrong password answers as before, `401 invalid_credentials`, and gives no challenge.

The answer has no tokens, but a short-lived challenge:

```json
{ "status": "mfa_required", "challenge": "kM3...", "expires_in": 300 }
```

The challenge is 256 random bits, only its hash is stored, and it works once. It is bound to the tenant, the user, the client and the audience that the sign-in asked for: another client, another tenant, or a client that lost the right to the audience gets `400 invalid_challenge`, the same answer as for an unknown, expired or used challenge. A user has one open challenge, so a new sign-in replaces the earlier one. A password change, a suspension, a deletion, a reset of the factor and ending the sessions of the user all end open challenges. A challenge lives 5 minutes (`mfa_required`) or 15 minutes (`mfa_enrollment_required`). The challenge is a bearer token: whoever holds it, from any address, can use it together with a valid code. It is not bound to an IP address or to a browser, because a backend that calls this API on behalf of a user has no stable address of the user to bind to. Keep it out of logs and URLs, send it only from the backend to Tugra over https, and do not hand it to a browser unless the backend is meant to. (The browser sign-in and the admin panel are different: they bind the second-factor step to the browser with a cookie.) Using it still needs a code from the factor of the user, so a leaked challenge alone gives nothing.

**Which users are asked.** A user with an authenticator app or a passkey has a second factor, and the policy `required` asks the others to set one up. Sign-in, the browser pages, the admin panel and password changes all apply this one rule. `change-password` accepts a code only: for a user whose only factor is a passkey it answers `401 mfa_required` (use a password reset), and for a user without a factor under `required` it answers `401 mfa_enrollment_required`.

**Checking a code.** `POST <issuer>/sign-in/mfa` with `challenge` and `code` answers like a sign-in that worked, with `"status": "authenticated"`. A wrong code answers `401 invalid_code` and leaves the challenge as it is. A user is locked out of codes after 5 wrong ones for an hour (`429 too_many_attempts`, with `Retry-After`), also for the right code. This limit counts per user across challenges and all endpoints here, and a right password does not lift it. Anybody who has the password can therefore use up the codes of a user and block their sign-in for an hour, but cannot sign in. A code works once: a replayed code is refused. The lock shows only on the request that checks a code: the password step still answers `mfa_required` while a user is locked, and the `429` comes with the first code. A client should show the `Retry-After` of that answer to the user. The counter of wrong codes is cleared by a right one, so a user who has the device is not locked by their own earlier typing mistakes.

**Recovery codes.** A user who has a factor has up to 10 recovery codes, each of the form `xxxxx-xxxxx` (50 random bits, lower case letters and digits without `i`, `l`, `o`, `0`, `1`). A code works once, in place of the 6-digit code, at every place that asks for a code: the second step of a sign-in, `remove`, `change-password`, the account pages and the admin panel. A recovery code counts against the same limit as a code of the app (5 wrong ones lock the user out for an hour). It does not change `amr`, which stays `["pwd", "otp", "mfa"]`. A recovery code does not prove who sets up the first factor: it is not an enrolment code. Only a keyed hash of each code is stored, so nobody can read the codes, and they exist only while the factor exists: removing or resetting the factor, an administrator's reset and deleting the user delete them.

- **Checking.** `POST <issuer>/sign-in/mfa` takes `recovery_code` in place of `code` (not both; `400 invalid_request`). A wrong one answers `401 invalid_code`, like a wrong code. A used one is refused. Using a code writes `user.mfa_recovery_use` (with how many are left) and queues a [security notice](#security-notices) to the user.
- **First codes.** The first 10 codes are shown once, when the factor is confirmed. `POST <issuer>/sign-in/mfa/confirm` has them in the answer with the tokens, as the new field `recovery_codes`. `POST <issuer>/mfa/confirm` keeps answering `204` unless the request has `"recovery_codes": true`: then it answers `200` with `{"recovery_codes": [...]}`. A client that leaves the flag out gets no codes, and the user makes them later with the call below.
- **New codes.** `POST <issuer>/mfa/recovery-codes` with `login`, `password`, `session_id` and the current `code` (or `recovery_code`) makes 10 new codes, which void the old ones, and answers `200` with `{"recovery_codes": [...]}`. It answers `409 mfa_not_enrolled` without a factor, `401 invalid_credentials`, `401 invalid_session` and `401 invalid_code` as the other calls do. The event is `user.mfa_recovery_regenerate`.
- **Browser and panel.** The browser step has a link "Use a recovery code". The first factor set up at the browser sign-in or at the admin panel shows the 10 codes once, before the sign-in goes on (the panel's answer has `recovery_codes` next to the session). The page `<issuer>/account/mfa` shows how many codes are left, warns at 2 or fewer, shows the codes of a new factor once, and makes new ones with the password and a code.
- **Encryption key.** The hash is keyed from `TUGRA_ENCRYPTION_KEY`. After a [key rotation](installation.md#rotating-the-encryption-key) that drops the old key, codes made under it stop working, and users make new ones. Codes cannot be re-keyed, because Tugra does not know them.

**Setting up a factor at sign-in.** After `mfa_enrollment_required` (the answer also has `"proof": "enrolment_code"`, see [Setting up the first factor](#setting-up-the-first-factor-under-required)):

1. `POST <issuer>/sign-in/mfa/enroll` with `challenge` and `enrolment_code` answers `{"secret": "...", "uri": "otpauth://..."}`: the key in base32 and the URI for a QR code. The label has the page title of the tenant (`Tugra` in the system realm) and the email address or username of the user. A second call makes a new secret and ends the first, as long as no code was confirmed. Neither value is stored in a form that can be read back, so show them once. Without a right `enrolment_code` the answer is `401` and nothing is set up.
2. `POST <issuer>/sign-in/mfa/confirm` with `challenge` and `code` confirms the factor and, because the code proves it, answers with the tokens. The challenge is used up.

#### Setting up the first factor under `required`

A password alone does not set up the first factor of a user. Under the policy `required`, a user with no confirmed factor needs a second proof besides the password, so a person who only knows the password cannot plant a factor, sign in with it and lock the user out. The proof is a one-time **enrolment code** of eight digits (shown as `1234 5678`; spaces and hyphens are ignored). There are three ways to get one:

| | How | For |
|---|---|---|
| Email | `POST <issuer>/sign-in/mfa/enrol-code` with `challenge` (signed in: `POST <issuer>/mfa/enrol-code` with `login`, `password` and `session_id`) queues a message to the verified address of the user and answers `204`. | A user with a verified email address, in a tenant with a working email server (the system realm has no email). |
| Administrator | `POST /api/v1/tenants/{tenant}/users/{user}/mfa/enrolment-code` ([management API](management-api.md#enrolment-code)) or `tugra mfa enrol-code <login>` for the system realm. | A user who cannot get email. The code is shown once to the administrator, who gives it to the user. |
| Invitation | Accepting an invitation proves control of the email address. The page that accepts it goes on to the set-up of the factor, with no code. | A user who was invited. The page signs nobody in: the user signs in afterwards. |

The code is not in the answer to the sign-in. `enrol-code` answers `409 enrolment_code_unavailable` when the user has no verified address, the tenant has no working email server, or the user is in the system realm, and then an administrator issues the code. The message has no link, so there is nothing to click: it only has the code and says that someone may know the password if the user did not ask for it.

- A code works for 10 minutes, once, and 5 wrong tries discard it (`401 invalid_enrolment_code`, the same answer for a wrong, used, expired or discarded code and for a code of another user). It belongs to one user of one tenant. Only a keyed hash is stored.
- A right code is tied to the sign-in that typed it (its challenge, its browser step or its session) for the next 15 minutes. Another sign-in of the same user needs a code of its own. The code is used up when the factor is confirmed.
- `enroll` and `confirm` both need the proof. Without it they answer `401 enrolment_code_required`, set nothing up and record `user.mfa_enroll` with the reason `enrolment_code_required`.
- Limits: 3 codes by email per hour for a user and for an address (`429 too_many_attempts` with `Retry-After`, like other messages that Tugra sends), and 20 tries of codes per hour for a user. Each wrong code also counts against the tries.
- A user who has a confirmed factor is not affected: the code is for the first factor only. Replacing or removing a factor still needs the current factor, or an administrator who resets it. Under `optional` nothing changes.
- The first factor of the admin panel's sign-in works the same way: the answer to the password has `"proof": "enrolment_code"`, and `POST /api/v1/panel/sign-in/mfa/enrol-code` sends the code.
- `enrolment_code` in the audit log is never a value: `user.mfa_enrol_code_send`, `user.mfa_enrol_proof` and `user.mfa_enrol_code_issue` say who did what, see [audit.md](audit.md).

**The policy.** `mfa` is a setting of the tenant and of the system realm ([management API](management-api.md#settings-and-the-mfa-policy), [file](declarative-config.md#mfa-policy-and-system-settings)). When it becomes `required`, refresh tokens that exist keep working until they expire, with the `amr` they have; only a new sign-in asks for the second factor. Access tokens are not touched either.

**Setting up or removing a factor when the user is signed in.** When the policy is `optional` (or `required`, for a user who signed in before it was), the application offers this in its settings. Each request carries the `login` and `password` of the user, as `change-password` does, and `session_id`, the `sid` of an open session of this user at this client. All answer `401 invalid_session` if the session is unknown, ended, of another user or of another client.

- `POST <issuer>/mfa/enroll` answers like the call above. Under `required`, a user without a factor needs an enrolment code first: send `enrolment_code` with this call and with `confirm`, or ask for one with `POST <issuer>/mfa/enrol-code`, see [Setting up the first factor](#setting-up-the-first-factor-under-required). It answers `409 mfa_disabled` while the policy is `off` and `409 mfa_already_enrolled` if the user has a confirmed factor.
- `POST <issuer>/mfa/confirm` with `code` confirms it and answers `204`. The session stays open.
- `POST <issuer>/mfa/remove` with `code` removes the factor and answers `204`. It answers `409 mfa_mandatory` while the policy is `required`: then only an administrator resets the factor, see the [management API](management-api.md). Without a factor it answers `409 mfa_not_enrolled`.

The session is the proof that the person is signed in: the backend vouches for it, and a password on its own sets up or removes nothing. What this does not stop: under `optional`, whoever holds the password of a user without a factor can sign in, and then plant a factor of their own, which locks the user out of sign-in until an administrator resets it. Under `required` the stolen password gives only the enrollment challenge, and that cannot set up the first factor without an enrolment code, so a password alone is no longer enough. In both cases `user.mfa_enroll` is in the audit log with the client, so an application can mail the user when it sees one, and an application can ask for the password again before it calls these endpoints.

**Changing the password.** A user who has a factor sends the code with the `change-password` request. Without `code` the answer is `401 mfa_required`, and with a wrong one `401 invalid_code`. The password is checked first, so a wrong password answers `invalid_credentials` as it does for everybody. Nothing changes and no session ends before the code is right.

**Errors.** `invalid_challenge` (400), `invalid_code` (401), `invalid_session` (401), `enrolment_code_required` and `invalid_enrolment_code` (401), `enrolment_code_unavailable` and `enrolment_code_not_needed` (409), `mfa_required` (401, change-password without a code), `mfa_disabled`, `mfa_mandatory`, `mfa_already_enrolled` and `mfa_not_enrolled` (409), `too_many_attempts` (429). A client that does not know the statuses treats them as a failure.

**Audit.** `user.mfa_enroll`, `user.mfa_remove`, `user.mfa_verify` for wrong codes, `user.mfa_recovery_use`, `user.mfa_recovery_regenerate`, and `user.sign_in` with the methods in `amr`, see [audit.md](audit.md).

### Audience

An access token is for the client's own audience (`audience` of the client, or its `client_id`). A client with `management_api: true` may ask for the management audience instead, with `"audience": "tugra"` in the sign-in request, or `audience=tugra` in the `client_credentials` request. Any other client asking for it is refused: `invalid_request` (400) at sign-in, `invalid_target` (400) at the token endpoint. A client may also name its own audience.

Access tokens for the management audience carry only `tugra:` permissions, other tokens never carry them. A sign-in for the management audience returns no refresh token, and refreshing a session always gives the client's own audience.

### Rate limiting

`sign-in` and `change-password` count every attempt, right or wrong, against the account (the login, in any spelling) and against the end user's IP address. Counters are in PostgreSQL and shared by all replicas.

| | Attempts | Per |
|---|---|---|
| Account and IP address together | 5 | 15 minutes |
| Account, from all addresses together | 50 | 15 minutes |
| IP address | 20 | 15 minutes |
| Running at the same moment, one account | 5 | (see below) |

**Parallel sign-ins of one account.** An attempt is counted when it starts, before the password is checked, and it is given back when the password was right. This is on purpose: it keeps many parallel guesses from getting past the limit. The consequence is that at most 5 sign-ins of one account can be running at the same moment. Above that, the sign-ins that start while 5 are still running get `429` with `{"error": "too_many_attempts"}` and `Retry-After`, **although the password is right**. Of 20 parallel sign-ins of one account, 5 work and 15 are refused. The account is not locked: it works again as soon as the running sign-ins end. A backend or a batch job must therefore not sign in once per request or once per worker with one technical account. Instead:

- If the caller is an application and not a person, use the [`client_credentials` grant](#machine-access): it needs no user sign-in and is limited per client at the token endpoint, not per account.
- If the caller acts as a user, sign in once, then reuse the access token until it expires and renew it with the refresh token, and share it between the workers.

**Guesses from many addresses.** The account has a count for each address (5 in 15 minutes) and one for all addresses together (50 in 15 minutes). One address is locked after 5 wrong passwords, as it always was, and that does not touch the account at other addresses. Guesses from many addresses lock the account at 50, and then only for addresses that have not signed in to it in the last 30 days: an address that has signed in to the account with the right password keeps its own 5 attempts, so somebody who guesses from the other side of the world cannot keep the user out of the place they always sign in from. The lock over all addresses also ends 15 minutes after it started, or when the password is reset. See [decisions](decisions.md#account-lockout-by-address).

The email address and the username of one user also share a count of 5 attempts in 15 minutes. When only that count is used up, the answer is `401` `invalid_credentials`, the same as for a wrong password, so it does not tell that two logins belong to one user.

The attempt over the limit and every attempt after it are refused with `429` and `{"error": "too_many_attempts"}` for 15 minutes, even with the right password. The response has a `Retry-After` header. A refused attempt does not extend the lock. A successful sign-in resets the account's count and gives its attempt back to the IP address, so many users behind one address do not use up its limit. IPv6 addresses count by their /64 prefix, and also by their /48, which may make 10 times as many attempts as a /64 (200 in 15 minutes), so a site that owns many /64 prefixes cannot multiply its limit. The response is the same for an account that exists and one that does not. The counters are keyed by an HMAC of the login or the address. The HMAC key is derived from `TUGRA_ENCRYPTION_KEY`, so the table holds no email addresses or IP addresses, and the hashes cannot be guessed back without that key. A [rotation of the encryption key](installation.md#rotating-the-encryption-key) resets the counters in effect.

**Sign-in requests of the authorization endpoint.** A request that sends the browser to the sign-in page stores a row for 15 minutes. An IP address may start 120 of them in 5 minutes, and a tenant 50,000 in 15 minutes, which is at most about 20 MB of waiting requests. Over a limit the application gets the error `temporarily_unavailable` at its redirect URI, with the `state` it sent, and nothing is stored; the lockout is 1 minute. A request of a browser that has a session, and a request that is refused, store nothing and do not count.

Other flows count apart from sign-in. Every purpose has its own counters, so requests for a password reset email never use up the attempts of sign-in. A purpose can limit per account, email address, IP address and tenant, each with its own window and lockout, and a refused request carries `Retry-After`. The IP address is counted first. A refused request counts only against the IP address and the limit that refused it, so a caller over one limit cannot use up the others.

**Too busy.** Every password check needs one of at most 4 hash slots of the process. The checks of logins that are no account (unknown logins, locked accounts) may use all slots but one, and give up after 1.5 seconds; the checks of known accounts give up after 5 seconds. A check that gives up is answered with `429` `too_many_attempts` and `Retry-After: 2`, and it is not counted against the account or the address: try again. Before the hash, a budget of 600 such checks a minute for each realm and 3000 for the instance is counted; beyond it the answer is `401` `invalid_credentials`, as for a wrong password, without a hash. A known account is never affected by the budget.

**Audit events of failures.** The failures of callers who are not known are written to the [audit log](audit.md#failures-of-anonymous-callers) within a budget of 10 events per address and 60 per realm in 5 minutes, then as one `failures_not_recorded` event. A lockout is written once when it starts. The limits above do not change: a failure that is not written still counts.

Errors are `{"error": "..."}`: `invalid_request` (400), `invalid_client` (401), `unauthorized_client` (403, the client lacks `direct_sign_in`), `invalid_credentials` (401), `too_many_attempts` (429) and `server_error` (500). `invalid_credentials` is the same for a wrong password, an unknown user and a user who cannot sign in, so it does not reveal which accounts exist. Only active users with a password can sign in.

### OpenID Connect

```
your app -> Tugra -> sign-in page -> back to your app with a code
```

Standard authorization code flow with PKCE. Use it for off-the-shelf applications, single-page applications and mobile apps.

By default Tugra shows its built-in sign-in page. A tenant can set its own title and logo, see [Branding](#branding). The built-in pages cover sign-in, sign-out, email verification, password reset and accepting an invitation. There is no self-registration page.

A client can instead set `login_url` and `login_client`:

1. Tugra stores the authorization request and redirects the browser to `login_url` with a single-use, short-lived `login_challenge`.
2. Your application authenticates the user and completes the challenge through the API, using the confidential client named in `login_client`.
3. Tugra returns a redirect URL. The browser follows it, and Tugra checks a cookie set in step 1, so a challenge cannot be completed in someone else's browser.

The details are in [Custom login page](#custom-login-page).

#### Sign-in page

When the browser has no single sign-on session, the authorization endpoint stores the request for 15 minutes and sends the browser to `<issuer>/login?request=<id>`. The id is random, 256 bits, and only its hash is stored.

- The page asks for an email address or a username, and a password. It has no self-registration and, where [SMTP](installation.md#email-smtp) is set up, a "Forgot your password?" link to the [password reset](#password-reset).
- It uses the same check as the direct API: the same limits per account and per IP address, the same lockout (one counter for both, so a lockout holds on both), and the same answer for an unknown account, a wrong password and a user who may not sign in. The IP address is the one of the browser: see [Client IP address](installation.md#client-ip-address).
- A failed sign-in keeps the request, so the user can try again until it expires. A request works once.
- A successful sign-in starts the single sign-on session and sets its cookie, ends the session that the browser had before (see [Sessions and sign-out](#sessions-and-sign-out)), and continues the authorization request.
- A request that is unknown, expired or used shows an error page. The page never redirects to a URL of the request, because that URL is not trusted yet.
- The sign-in is in the audit log as `user.sign_in` with `via: browser`.

#### Second factor in the browser

A user who has a [second factor](#second-factor), or who has none while the tenant policy is `required`, does not get a session after the password. The page sends the browser (`303`) to `<issuer>/login/mfa?step=<id>` instead.

- **No session before the code.** No single sign-on session and no cookie exist until the code is right. The step is a one-time token (purpose `mfa_step`) that holds the user and the authorization request. Only its hash is stored. It lives 5 minutes for a code and 15 minutes for a set-up, and a password change, a suspension, a deletion, a reset of the factor and ending the sessions of the user all end it.
- **Bound to the browser.** The password page sets a short-lived `HttpOnly`, `Secure`, `SameSite=Lax` cookie that the step needs. Another browser that gets the URL sees an error page and uses nothing up. The form also has a CSRF token bound to the step and checks the origin, like the other pages.
- **A code.** A wrong code answers `401`, shows the page again and keeps the step. The limit is the one of the direct API: 5 wrong codes lock the user out for an hour (`429`). A right code uses the step up, starts the session with `amr` `["pwd", "otp", "mfa"]` and continues the authorization request, or for a `login_url` the redirect to the application. A code works once.
- **Set-up.** Under `required`, a user without a factor first sees a page that asks for an enrolment code, with a button that sends one by email and a field for the code, see [Setting up the first factor](#setting-up-the-first-factor-under-required). A right code shows the page that asks them to set one up. A set-up without the code answers `401` and sets nothing up. A button makes the key and shows a QR code and the key as text. The QR code is made on the server as an inline SVG image: the page has no script, loads nothing from another host, and its policy allows only `img-src data:`. The key is in the page and nowhere else: not in a URL, a cookie, a header or a log. It cannot be shown again, so a wrong code makes a new key and says so. The first right code confirms the factor and signs the user in.
- **Accessibility.** The code field has a label and `autocomplete="one-time-code"` and `inputmode="numeric"`, the QR code has a text alternative and the key is shown as text, and an error is in an element with `role="alert"` that the field points to. The pages work with the keyboard and need no script.
- **Audit.** `user.mfa_verify` for a wrong code, `user.mfa_enroll` for a set-up, and `user.sign_in` with `via: browser`, see [audit.md](audit.md).

**Self-service.** A signed-in user opens `<issuer>/account/mfa`. It needs the single sign-on session of the browser (without it: `401`). Under `optional` the user sets up a factor there. Under `required` the page only says that the factor is on, and for a user without a factor it asks for an enrolment code first, then for the password. Under `off` it says that the tenant does not offer one. A session is not enough to change anything: setting up needs the password, and removing a factor needs the password and a code. Removing is refused under `required`. When a factor is confirmed there, the session counts as signed in with it (`amr` becomes `["pwd", "otp", "mfa"]`). The form is bound to the session, so a token of another session does not work.

**Asking again.** The single sign-on session keeps how the user signed in. If the user needs a second factor (they have one, or the policy is `required`) and the session was made without one, the authorization endpoint does not use it: it sends the browser to sign in again. This holds for sessions made before a factor was set up or before the policy changed. `prompt=none` answers `login_required` and never passes a missing second factor. `prompt=login` and `max_age` work as before and ask for the second factor again.

#### Branding

Two optional tenant settings change how the built-in pages look. They have the same names in the configuration file and in the management API.

| Setting | Value | Limit |
|---|---|---|
| `page_title` | text shown at the top of each page and in the title of the browser tab | 100 characters, no control characters, no spaces around it |
| `logo` | a data URI of an image: `data:image/png;base64,...` or `data:image/jpeg;base64,...` | 32 KiB of image, at most 1024 by 1024 pixels |

The logo is part of the settings, not a link, so the pages load nothing from other hosts. A URL is not accepted, and SVG is not accepted because it can carry scripts. The content has to be a PNG or JPEG image of the type that the URI names. A page with a logo adds `img-src data:` to its `Content-Security-Policy`.

The title is always shown as text, never as markup. The branding is on every page of the tenant: sign-in, sign-out, signed out, email verification and the error pages. The system realm has no pages. `PUT` on the settings replaces all of them, so a request that leaves these out removes them.

Make the value from a file:

```
printf 'data:image/png;base64,%s' "$(base64 < logo.png | tr -d '\n')" > logo.uri
```

In the configuration file, `logo: ${file:/etc/tugra/logo.uri}` reads it.

#### Custom login page

A client with `login_url` sends a user without a session to your application instead of the built-in page. The application is the confidential client named in `login_client`. There is an [example](../examples/customlogin).

When the browser arrives, Tugra stores the authorization request and sends the browser to `login_url?login_challenge=<challenge>`. It also sets a cookie that ties the challenge to this browser. The challenge is random (256 bits), only its hash is stored, it works once and lives for 15 minutes. If the `login_client` is missing, public or disabled, the application gets `temporarily_unavailable` instead. One IP address can start 100 of these sign-ins in 5 minutes.

The application calls these endpoints with HTTP Basic authentication, as at the token endpoint. The limits of client authentication are the same too. Answers carry `Cache-Control: no-store`.

| Request | Body | Answer |
|---|---|---|
| `GET <issuer>/login-challenges/{challenge}` | | `client` (`client_id`, `name`), `scopes`, `prompt`, and if the request had them `max_age`, `login_hint` and `subject` |
| `POST <issuer>/login-challenges/{challenge}/accept` | `subject`, `auth_time`, optional `context` | `redirect_to` |
| `POST <issuer>/login-challenges/{challenge}/reject` | `error` | `redirect_to` |

```bash
curl -u "$CLIENT_ID:$CLIENT_SECRET" -H 'Content-Type: application/json' \
  -d '{"subject": "8f1c...", "auth_time": 1800000000}' \
  https://auth.example.com/t/acme/login-challenges/$CHALLENGE/accept
```

- `subject` is the id of an active user of the tenant, the `sub` of the user's tokens. If the request had an `id_token_hint`, the answer has its user as `subject`, and no other is accepted.
- `auth_time` is when the user signed in at your application, in seconds since 1970. It may not be in the future (one minute of clock difference is allowed) or older than the longest lifetime of a single sign-on session. `prompt=login` and `max_age` ask for a newer sign-in: an older one is refused with `login_required`, and you sign the user in again.
- `context` is a JSON object of at most 2048 bytes. Tugra keeps it with the single sign-on session and does not put it into tokens or logs. It is deleted with the user.
- `error` is `access_denied`, `login_required`, `interaction_required` or `temporarily_unavailable`. The application of the user gets it at its redirect URI.

Errors are `invalid_client` (401), `not_found` (404: the challenge is unknown, expired, answered, or belongs to another `login_client`), `invalid_request`, `invalid_subject` and `login_required` (400), `too_many_attempts` (429) and `server_error` (500). A refused call does not use the challenge up.

**Administrators.** A login application cannot sign in a user who holds any `tugra:` permission through a role: `accept` answers `invalid_subject`, and if the permission is granted after the accept, the browser gets `access_denied` and no session. Such a user signs in on Tugra's own pages: through a client that has no `login_url`, which starts a single sign-on session that then serves the clients of the application too. A request with `prompt=login` or `max_age` to a client with `login_url` goes to the application again, so an administrator cannot complete it there (with [`idp_hint`](social-login.md) the person goes to the provider instead).

Send the browser to `redirect_to` within 2 minutes. It points to `<issuer>/login/complete`. Tugra checks the cookie, so only the browser that started the sign-in can finish it. A browser without the cookie gets an error page and uses nothing up. Then Tugra checks the authorization request against the client again (an answer of an application that is no longer the usable `login_client` gets `access_denied`), starts the single sign-on session as the built-in page does, ends the session that the browser had, and sends the browser back to the application with a code. Other clients of the tenant are then signed in without a new visit to your application.

Your application checks the password, so its own rate limits and lockout protect it.

**Second factor.** The accept call does not skip the second factor. If the user has one, or has none while the policy is `required`, Tugra does not start the single sign-on session at `login/complete`. It sends the browser to its own page for the code or the set-up instead, see [Second factor in the browser](#second-factor-in-the-browser), and then finishes the sign-in as above. Your application does not see the code and has nothing to implement. The `auth_time` of such a session is the time of the code, not the `auth_time` you sent, because the sign-in is complete only then. A tenant with the policy `off` and users without a factor sees no change.

#### Authorization endpoint

`GET` or `POST <issuer>/authorize`. The system realm has none. A `POST` sends the parameters as `application/x-www-form-urlencoded`; the query string of a `POST` is ignored. The answer is a code, which the `authorization_code` grant of the token endpoint redeems, see [Authorization code grant](#authorization-code-grant).

| Parameter | Rule |
|---|---|
| `client_id` | a client of the tenant with the `authorization_code` grant, not disabled |
| `redirect_uri` | required; one of the client's `redirect_uris` (exact match, a loopback URI may differ in its port) |
| `response_type` | `code` |
| `response_mode` | `query`, the default |
| `scope` | required, has to include `openid`, and only scopes that the client may request |
| `state`, `nonce` | optional, at most 512 characters, no control characters |
| `code_challenge`, `code_challenge_method` | `S256` only (`plain` is refused). Required for a public client. A request that has a challenge needs the `code_verifier` at the token endpoint, for every client |
| `prompt` | `none`, `login` and `consent`. `consent` shows the [consent page](#consent) again for a client with `require_consent`; other clients ask for nothing, so relying parties that send it to get `offline_access` work. `select_account` is answered with `interaction_required`, because Tugra has no such screen. `none` cannot be combined |
| `max_age` | seconds; a sign-in that is older, or `0`, makes the user sign in again |
| `login_hint` | shown in the login field of the sign-in page |
| `id_token_hint` | an ID token of this issuer for this client, expired or not. If it names another user than the one who is signed in, the session is not used |
| `idp_hint` | `google` or `apple` ([guide](social-login.md)): where the person signs in if there is no usable session. The sign-in goes straight to that provider, and a client `login_url` is not used. A value that is not one of the two, a repeated parameter, or a provider that the tenant has not enabled gives `invalid_request`. With a usable session it changes nothing, and with `prompt=none` it is ignored (`login_required`). A server that does not know the parameter ignores it |

`request`, `request_uri` and `registration` are refused, and discovery says `request_parameter_supported`, `request_uri_parameter_supported` and `claims_parameter_supported` are `false`. A parameter that is sent twice is refused. Other parameters, such as `ui_locales`, are ignored. So are `claims` and `acr_values`, which OpenID Connect makes voluntary: the tokens and UserInfo are the same as without them, and there is no `acr` claim.

What happens:

1. Until the `redirect_uri` has matched one of the client's, an error is shown as a page and the browser is never redirected. The same holds for an unknown or disabled client and for a client of another tenant.
2. After that, an error goes back to the redirect URI as `error`, `error_description` and `state`. The codes are `invalid_request`, `unsupported_response_type`, `invalid_scope`, `request_not_supported`, `request_uri_not_supported`, `registration_not_supported`, `login_required`, `interaction_required`, `temporarily_unavailable` and `server_error`. The description never repeats what the request sent.
3. With a single sign-on session, and without `prompt=login`, an exceeded `max_age` or a mismatching `id_token_hint`, the endpoint issues a code and redirects at once. The use renews the idle time of the session.
4. Without one, `prompt=none` returns `login_required`. Otherwise the endpoint stores the request (see [Sign-in page](#sign-in-page)) and sends the browser to the page, or for a client with `login_url` to your application (see [Custom login page](#custom-login-page)). After the sign-in it issues the code, checking the request against the client again, as the client may have changed in the meantime. With an `id_token_hint`, the user who signed in has to be the one it names, or the application gets `login_required` (`invalid_subject` for a custom login page that accepts another one).

An authorization code is random (256 bits), lives for one minute and works once, also across replicas. Only its hash is stored. It is bound to the client, the redirect URI, the scopes, the `nonce`, the PKCE challenge, the user, the single sign-on session and the time of the sign-in (`auth_time`). A code that is used a second time is not forgotten: the row stays for a day, so that the token endpoint can tell a reuse from a code that never existed, and end the session it started. Responses carry `Cache-Control: no-store`, `X-Frame-Options: DENY` and `Referrer-Policy: no-referrer`. Hidden-frame `prompt=none` does not work, because the pages cannot be framed.

Failed requests that came back to a trusted redirect URI are in the audit log as `authorization.code_issue` with outcome `failure`. At most 30 per IP address in 5 minutes are recorded, so that nobody can fill the log.

#### Authorization code grant

`POST <issuer>/oauth/token` with `grant_type=authorization_code`, `code`, `redirect_uri` and, for a request that had a PKCE challenge, `code_verifier`. The body is `application/x-www-form-urlencoded`.

```bash
curl -d grant_type=authorization_code -d code="$CODE" -d redirect_uri="$REDIRECT_URI" \
  -d code_verifier="$VERIFIER" -d client_id=spa https://auth.example.com/t/acme/oauth/token
```

The client authenticates by its kind:

- A **confidential** client sends its secret with HTTP Basic, or `client_id` and `client_secret` in the body.
- A **public** client sends only `client_id`. It cannot send a secret, an `Authorization` header or a client assertion, and it is refused if it does. A public client may use this grant and `refresh_token`, nothing else.

The answer has `access_token`, `id_token`, `token_type`, `expires_in`, `scope` and, only if the scopes include `offline_access` and the client holds the `refresh_token` grant, a `refresh_token`. The access token has the claims of [Access token claims](#access-token-claims) and `scope`, and its `aud` is the client's own audience. The ID token is described under [ID token and scopes](#id-token-and-scopes). A refresh keeps the scope of the session and the `scope` claim (it may repeat that scope, not change it), and issues a new ID token if the scope has `openid`.

The code is used up before anything else is checked, so every failure leaves it used up. `invalid_grant` (400) answers all of these, and says nothing about which one it was:

- the code is unknown, expired, of another tenant or of another client,
- the `redirect_uri` is not exactly the one of the authorization request,
- the request had a PKCE challenge and the `code_verifier` is missing, malformed (RFC 7636: 43 to 128 characters of `A-Z a-z 0-9 - . _ ~`) or does not match. This holds for every client, also a confidential one. A request that had no challenge needs no verifier, and a verifier sent then is refused,
- the user is no longer active, or the single sign-on session of the sign-in has ended.

A missing `code` or `redirect_uri` is `invalid_request`, a client that fails to authenticate or is disabled is `invalid_client` (401), and a client that lacks the grant is `unauthorized_client`.

**Reuse.** A code that is presented a second time gets `invalid_grant`, and Tugra ends the client session that the first use started. Its refresh tokens stop at once, and access tokens already issued live until they expire. The event `authorization.code_reuse_detect` is recorded, see [audit.md](audit.md). A code whose first use failed started no session, so nothing ends, but the event is recorded all the same. Of any number of requests that present one code at the same moment, also on different replicas, at most one gets tokens. A second use can come before the first has started its session: then the session is ended as soon as it exists, and the first request gets `invalid_grant` too.

**The session.** A successful exchange creates the client session in the tenant, linked to the single sign-on session of the sign-in. It keeps the `auth_time` of that sign-in and the granted scopes. Signing out ends it. Without `offline_access` it also ends when the single sign-on session runs out, see [Sessions and sign-out](#sessions-and-sign-out).

**Limits.** Counters are in PostgreSQL, so replicas share them. A request over a limit gets `429` with `{"error": "too_many_attempts"}` and `Retry-After`.

| | Counted | Per client | Per IP address |
|---|---|---|---|
| Client authentication (confidential clients, every grant) | wrong secrets; a right secret clears the count of the client | 100 in 5 minutes, lockout 1 minute | 30 in 5 minutes, lockout 5 minutes |
| Code exchange | codes that do not work (`invalid_grant`); a success clears the count of the client | 300 in 5 minutes, lockout 1 minute | 30 in 5 minutes, lockout 5 minutes |

Right requests are not counted and write no counter, so a busy application is never refused for the requests it has running ([decisions](decisions.md#counting-only-failures-at-the-token-endpoint)). One process checks at most as many secrets or codes at a time as there are failures left (30 from one address); further requests wait for a moment. The failure that reaches a limit starts the lockout.

The limit per client is high on purpose: every user of the application shares it, so a low one would let anybody lock them all out. Secrets and codes are long and random, so the limits bound the load, they are not what protects them. The IP address is the one of the request, see [Client IP address](installation.md#client-ip-address).

**Browsers.** A single-page application calls the token endpoint and UserInfo from the browser. Tugra answers a cross-origin request only for the origins of the redirect URIs of the client that is calling: the answer has `Access-Control-Allow-Origin` with that origin, and `Vary: Origin`. For any other origin the answer has no CORS headers, so the browser does not let the page read it. A preflight request is allowed if a client of the tenant has a redirect URI at the origin: for `POST` and the `Content-Type` header at the token and revocation endpoints, for `GET`, `POST` and the `Authorization` and `Content-Type` headers at UserInfo. It is cached for 10 minutes. The discovery document and the keys do not say which client asks, so they are readable by the pages at the origin of any redirect URI of a client of the tenant that can sign users in. An origin is `scheme://host[:port]` and is compared exactly, so a loopback redirect URI with another port is another origin. Credentials such as cookies are never allowed. A request that does not authenticate a known client, or does not carry a valid access token, gets no CORS headers. The system realm has no CORS headers.

Hidden-frame `prompt=none` is not supported, because the pages send `X-Frame-Options: DENY`. A single-page application uses the code flow and refresh tokens.

**What this version supports.** The authorization code flow works end to end: authorization endpoint, token endpoint with an ID token, and UserInfo. Discovery of a tenant lists the authorization endpoint, the code flow, `userinfo_endpoint`, `end_session_endpoint`, `scopes_supported` and `claims_supported`, and the method `none` if the tenant has a public client. RP-initiated logout (see [End session endpoint](#end-session-endpoint)) is supported. Token revocation (see [Revocation endpoint](#revocation-endpoint)) is supported. [Email verification](#email-verification), [password reset](#password-reset) and [invitations](#invitations) are supported. The system realm has no code flow.

## Sessions and sign-out

### Account page

Every tenant has a built-in page where a signed-in user manages their own account, with no application code: `<issuer>/account`, that is `https://<public host>/t/<tenant>/account`. An application can send its users there, for example from a "Manage your account" link, or let them reach it from the confirmation page of the [end session endpoint](#end-session-endpoint), which links to it. It needs the single sign-on session of the browser, so a browser without one gets `401`: send the user through a sign-in first.

The page has these sections. **Password**: the current and a new password, with the rules of the direct API (`PUT .../change-password`), and the code of the second factor if the user has an authenticator app. A user whose only factor is a passkey changes the password within 10 minutes of a sign-in that had the second factor, or with a password reset. Under `mfa: required`, a user without a factor sets one up first. A change ends every other session and all refresh tokens of the user. The browser that made the change stays signed in. **Two-factor sign-in**: a link to `<issuer>/account/mfa`, see [Second factor](#second-factor). **Sessions**: the browsers and applications that are signed in, with "Sign out" for each and "Sign out everywhere else". The page asks for the current password again for every change, even though the user is signed in. It cannot end the session of the browser it runs in (use the sign-out page) and cannot touch the sessions of other users. **Applications with access**: shown when the user has [consented](#consent) to an application, with the scopes and "Remove access".

The forms have a CSRF token that belongs to the sign-in of the browser, and the page refuses a request that does not come from the public origin. A wrong password counts against the same rate limit as sign-in and gives `429` with `Retry-After` when it is reached. The page is in the [language of the user](guides/languages.md), has the [branding](#branding) of the tenant, loads no script, and is never cached. The audit events are the ones of the direct API with `via: account`: `user.password_change`, `session.end` and `consent.revoke`, see [audit.md](audit.md). The user also gets the [security notice](#security-notices) for a new password.

**Setting.** `account_page` is `on` (the default) or `off`, per tenant, in the [settings API](management-api.md#settings-and-the-mfa-policy) and in the [configuration file](declarative-config.md#account-page). Under `off` the page answers `404` and the sign-out page has no link to it. The second factor page `<issuer>/account/mfa` is not affected.

A sign-in creates a server-side session in the tenant. Refresh tokens belong to the session, and `sid` identifies it. With OpenID Connect the browser also holds a single sign-on session, which gives single sign-on across the tenant's applications.

The single sign-on session is one row per sign-in in a browser. The sessions of the clients that were started from it point to it and keep its `auth_time`. A session of the direct API has no single sign-on session. `sid` is always the id of the client session, never of the single sign-on session.

The browser holds a random token in a cookie. Only its hash is stored. The cookie is `HttpOnly` and `SameSite=Lax`, it is limited to the issuer path of the tenant (`/t/<tenant>`), and it lasts as long as the longest lifetime of the session. It is `Secure` and named `__Secure-tugra_sso`, except when `TUGRA_PUBLIC_URL` is plain `http` at a loopback address (`localhost`, `127.0.0.1`, `::1`, for development): then it is not `Secure` and has the name `tugra_sso`, because browsers refuse a `__Secure-` cookie that is not `Secure`. The attributes come from `TUGRA_PUBLIC_URL`, never from the request. A cookie of one tenant is not accepted by another.

A single sign-on session ends, with the sessions of **all** its clients, when:

- the user signs out,
- the user is suspended or deleted,
- the password of the user is changed or reset,
- an administrator ends it, or every session of the user, through the [management API](management-api.md#user-sessions).

It also runs out: when it is idle for longer than the idle time, or lives longer than the longest lifetime (see below). What happens to the client sessions then depends on the scopes of the sign-in:

| Client session | When the single sign-on session runs out | Limited by |
|---|---|---|
| without `offline_access` | ends with it. A refresh is refused from that moment | the single sign-on lifetimes |
| with `offline_access` | stays open. It can be refreshed and UserInfo answers it | the [refresh token lifetimes](#refresh-rules) only |

A use of the refresh token does not renew the idle time of the single sign-on session. The direct API has no single sign-on session, so only the refresh token lifetimes apply to it. An application that should keep a user signed in without a browser visit asks for `offline_access`.

Signing out, suspending or deleting a user and changing or resetting the password end the session: the cookie stops working and the refresh tokens are revoked, those of `offline_access` sessions too, also after the single sign-on session ran out. Access tokens that were already issued stay valid until they expire. Two cases to know:

- A sign-out on the page without a valid `id_token_hint` ends the sign-in that the browser still holds. If it ran out, there is nothing to end, and `offline_access` sessions stay. Applications should send the hint.
- A new sign-in in a browser ends the single sign-on session that the browser still holds (for example after `prompt=login`). This is the same for the sign-in page and for a [custom login page](#custom-login-page).
  - **The same user** signs in again: client sessions without `offline_access` end. Those with `offline_access` stay and belong to the new sign-in from then on. A sign-out of the new sign-in ends them, also with an ID token of one of them.
  - **Another user** signs in: all client sessions of the earlier sign-in end.
- A sign-in that already ran out is not touched by a new sign-in. So a later sign-out of the new sign-in does not end the `offline_access` sessions of the old one.

OpenID Connect RP-initiated logout is supported (see [End session endpoint](#end-session-endpoint)); back-channel logout tells the clients (see [Back-channel logout](#back-channel-logout)). The maintenance task ends a session that ran out, which is not recorded in the audit log, and leaves `offline_access` client sessions open. It deletes a session, with its refresh tokens, 30 days after it ended or passed the longest refresh lifetime of its tenant. A single sign-on session is deleted 30 days after it ended, but not while a client session of it is open.

## Tokens

| | Access token | Refresh token |
|---|---|---|
| Format | signed JWT (RS256) | random opaque string |
| Default lifetime | 10 minutes | 14 days idle, 90 days maximum |
| Verified by | your backend, using JWKS | Tugra only |
| Stored | no | hashed |
| Revocation | valid until it expires | immediate |

The lifetimes of refresh tokens are tenant settings: the idle lifetime (14 days by default, at least a minute) and the maximum lifetime (90 days by default, at most 365 days and not below the idle lifetime). The single sign-on session has two lifetimes of the same kind: the idle time (8 hours by default, at least a minute) and the longest lifetime after sign-in (24 hours by default, at most 365 days and not below the idle time). A use of the session renews the idle time, never the longest lifetime. Each setting has a name for each surface:

| Surface | Refresh idle | Refresh maximum | Single sign-on idle | Single sign-on maximum |
|---|---|---|---|---|
| Configuration file | `refresh_token_idle_ttl` (`14d`, `2h`) | `refresh_token_max_ttl` | `sso_session_idle_ttl` | `sso_session_max_ttl` |
| Management API | `refresh_idle_seconds` | `refresh_max_seconds` | `sso_idle_seconds` | `sso_max_seconds` |

The tenant setting `token_metadata_claims` (a list of keys, the same name in the configuration file and the management API) names the metadata keys that go into tokens, see [Access token claims](#access-token-claims). `PUT` on the settings replaces all of them, so a request that leaves it out removes the list.

A caller of the management API that does not send the single sign-on settings gets the defaults. The settings `page_title` and `logo` are described in [Branding](#branding). The setting `default_locale` is the [default language](guides/languages.md) of the pages and emails, and a request that leaves it out keeps it.

### Verifying access tokens

Your backend verifies the signature with the tenant's public keys and checks the header `typ` is `at+jwt`, and `iss`, `aud` and `exp`. Checking `typ` stops an ID token from being accepted as an access token. It does not call Tugra for each request.

- Discovery: `<issuer>/.well-known/openid-configuration`. It lists what the issuer supports. The system realm lists the token endpoint, the keys and the `client_credentials` and `refresh_token` grants. A tenant also lists the authorization code flow, UserInfo, the scopes and the claims (see [Authorization code grant](#authorization-code-grant)).
- Keys: `<issuer>/.well-known/jwks.json`

Each issuer signs with its own RS256 key. After a rotation the replaced key stays published for 24 hours, so tokens it signed stay valid. A key that was replaced more than 24 hours ago is deleted by the maintenance task, which runs every minute on every replica. A verifier that meets an unknown key ID fetches the keys again.

A system administrator rotates the key of a tenant, or of the system realm, with `POST /api/v1/tenants/{tenant}/signing-keys/rotate` (`system` for the system realm). The call returns `204`, and the new key signs from then on. Tokens that the old key signed stay valid until they expire, because the old key stays published. Rotation is not scheduled: rotate when a key may be exposed, or on your own schedule from a job that calls the endpoint.

There is no introspection endpoint. A client revokes a refresh token at the [revocation endpoint](#revocation-endpoint), and an administrator ends sessions through the [management API](management-api.md#user-sessions). Refresh tokens stop at once. An access token cannot be revoked and is valid until it expires, at most 10 minutes.

### Access token claims

Access tokens follow the JWT profile of RFC 9068.

```json
{
  "iss": "https://auth.example.com/t/acme",
  "sub": "8f1c...",
  "aud": "backend",
  "client_id": "web",
  "sid": "5b2e...",
  "jti": "c93a...",
  "iat": 1800000000,
  "exp": 1800000600,
  "scope": "openid profile email",
  "amr": ["pwd"],
  "email": "ada@acme.com",
  "email_verified": true,
  "name": "Ada",
  "preferred_username": "ada",
  "roles": ["accountant"],
  "permissions": ["invoice:read"],
  "metadata": { "department": "finance" }
}
```

- `amr` says how the user signed in, with the values of RFC 8176: `["pwd"]` for a password, `["pwd", "otp", "mfa"]` for a password and a code of an authenticator app. A backend that wants a second factor for a sensitive action checks for `mfa`. The method belongs to the session, so a refresh repeats it. A session of an earlier release counts as `pwd`. Machine tokens have no `amr`. The claim is in access tokens and ID tokens, not in UserInfo. A sign-in in the browser, on the built-in page or at a `login_url`, says `pwd, otp, mfa` after a code. A sign-in with Google or Apple ([guide](social-login.md)) says `["fed"]`, and `["fed", "otp", "mfa"]` after a code of the tenant's second factor. Google, Apple and GitHub cannot be made to ask the person to sign in again, so `prompt=login` and `max_age` do not force it, and `auth_time` of such a sign-in is only the time the person came back to Tugra. A generic, Microsoft or SAML provider is checked when the request has `prompt=login` or `max_age`, see the [table](social-login.md#signing-in-again-promptlogin-and-max_age). A backend that needs step-up checks `amr` for `mfa`, see [Signing in again](social-login.md#signing-in-again-promptlogin-and-max_age). Access tokens and ID tokens of such a sign-in also have `idp` (`google` or `apple`), which a refresh repeats; tokens of a password sign-in have no `idp`.
- `aud` names the API that will receive the token. It is the client's `audience` setting, or its own `id`.
- `email` is absent for users who have none.
- `metadata` contains only the keys of the user's metadata that the tenant setting `token_metadata_claims` lists, and it is left out if none of them is set. A tenant that lists no keys puts no metadata into tokens. The setting is a list of at most 50 keys of at most 128 characters. A key holds its whole value, so keep values small. Changes apply to the next token, also on a refresh.
- `scope` is in tokens of the authorization code flow only, and lists the granted scopes.
- `email_verified` is not in access tokens. The ID token and UserInfo carry it, and it is `true` only for an address that is verified, see [Email verification](#email-verification). Treat an address with `false` as not proven.
- `permissions` is the list of the permissions of the user's roles, without the `tugra:` ones. The tenant setting `token_claims` can leave it out, see [Roles only](#roles-only).
- For machine tokens, `sub` equals `client_id` and there is no `sid` or user claim.

### Roles only

A user with many roles can have a long list of permissions, and the list is in every access token and ID token. The tenant setting `token_claims` has two values:

- `roles_and_permissions` (the default): tokens carry `roles` and `permissions`, as in the examples above.
- `roles_only`: tokens carry `roles` and no `permissions` claim at all. The claim is left out, not empty, so an application cannot mistake "not in the token" for "the user has none". The application maps role names to what they allow, in its own code or configuration, or reads the permissions from its own store.

It applies to every token of the tenant that carries roles: access tokens, ID tokens (with the `profile` scope), UserInfo, and the access tokens of the `client_credentials` grant, for the code flow, the direct API and refreshes alike. Roles and the setting are read again on every refresh, so a change applies within one access token lifetime, and a token that was issued before the change keeps the claims it has.

Access tokens for the management audience (`aud` is `tugra`) always keep their `tugra:` permissions. The management API checks the permissions that the caller holds now, not the claim, but a client that reads the claim would otherwise find it gone, so the setting leaves these tokens alone. Nothing changes for a tenant that does not set it.

The setting is in the [settings API](management-api.md#settings-and-the-mfa-policy), the [configuration file](declarative-config.md#token-claims) and the admin panel (Settings, "Permissions in tokens"). See [decisions](decisions.md#roles-only-token-claims).

### Email verification

Every user has a flag `email_verified`. It starts as `false`. Changing the email address clears it and ends the open links. It becomes `true` in two ways, both through the [management API](management-api.md#email-verification):

- **A link.** `POST .../users/{user}/email-verification` sends the user a message with a link to `<issuer>/verify-email`. The link works once, for 24 hours, and a new message ends the older links. It is bound to the user and to the address that got it, so it cannot verify another address.
- **By an administrator.** `PUT .../users/{user}/email-verified` marks the address without a message, for an address that was verified elsewhere.

Opening the link uses nothing up, because mail scanners open links too. Tugra moves the token out of the address into a cookie that lasts 15 minutes and applies to this page only, and shows a button. The address is verified when the user presses it. The link therefore needs a browser that accepts cookies. An account that has a password and an address that is not verified (for example a user that an application created with a password) holds that password only if the person shows it: the page asks for the password, with a second button for a person who did not choose one. The right password keeps the account as it is. The second button runs the same clean-up as a social link (password, sessions, second factors, passkeys, personal access tokens, linked identities and open links are removed) and the person chooses a password with the password reset. A wrong password verifies nothing and leaves the link usable; 10 tries in 15 minutes per user are allowed. See [decisions](decisions.md#the-email-verification-link-follows-the-same-rule). A link that is unknown, expired, used, replaced, of another tenant, or for a user who is suspended or has a new address shows one and the same error page. The system realm has no email flows.

Sending needs [SMTP settings](installation.md#email-smtp). At most 3 messages an hour go to one user or one address, and 300 an hour in one tenant.

### Password reset

A user with an email address can choose a new password without an administrator. There are two ways to ask for a link:

- **The built-in page** `<issuer>/forgot-password`, linked from the sign-in page.
- **The direct API**, for applications with their own UI: `POST <issuer>/password-reset` with `{"email": "...", "ip": "..."}`, the client authentication of `sign-in` and the `direct_sign_in` grant. `ip` is optional, the address of the end user, for the rate limit. It answers `204`, or `invalid_request` (400), `smtp_not_configured` (409), `too_many_attempts` (429, with `Retry-After`) or the client errors of `sign-in`.

The answer is the same whether an account has the address or not. The account is looked up and the message is queued after the answer, so the time does not tell either.

A message goes to an **active** user, whether the address is verified or not. Only an administrator or a client with `tugra:users:write` can set an address, and most are never verified, so a rule of verified addresses only would leave most users without a reset. Using the link proves the address and marks it verified. If the address was not verified before, the same step also removes what the person who made the account may hold: second factors, passkeys, personal access tokens and linked identities (the sessions end for every reset), see [Pre-registration takeover](decisions.md#pre-registration-takeover). A mistyped address therefore lets whoever reads it take over the account, so check addresses that you enter. Invited users (they have an invitation instead), suspended and deleted users and users without an email address get nothing. For a user without an address an administrator sets the password through the management API.

The link opens `<issuer>/reset-password` in the built-in page, also for applications with their own UI. It works once, for one hour, and a new message ends the older links. It is bound to the user and to the address that got it. A change of the address, a suspension and a password that is set in another way end it too. As with [email verification](#email-verification), opening the link uses nothing up and the page needs cookies.

The new password follows the password rules. Setting it ends every sign-in in a browser and every session of a client, also those with `offline_access`, so all refresh tokens stop. It also clears the sign-in lockout of the account (not the one of an IP address). Access tokens that are already issued stay valid for applications that only verify the signature, until they expire.

At most 3 requests an hour are accepted for one address, 10 from one IP address and 300 in one tenant. These limits count apart from sign-in, so a flood of requests locks nobody out of signing in. The message holds no password and no personal data beyond the address it goes to. The system realm has no email flows.

### Security notices

A person should hear when something important about their account changes, so that a stolen password or a rogue administrator cannot act unseen. Tugra sends a short plain email to the address of the user, through the same queue as the other messages, when:

- the password is changed (the direct API, the account pages), reset with a link, or set by an administrator,
- a second factor is added, removed, or reset by an administrator or on the command line,
- a recovery code is used, new recovery codes are made, or an administrator deletes them,
- three wrong codes of the second factor are entered within an hour, in any place that asks for a code; at most one such notice per user and day, counted in the database,
- the email address is changed: this message goes to the **old** address, and does not name the new one,
- all sessions of the user are ended by someone else (the management API). A user who ends their own sessions, and the end of a single session, send nothing.

Administrators (users with `tugra:settings:write`, at most 100; in the system realm every user) get a notice when the settings of the email server, of LDAP or of an identity provider of their tenant are changed or removed through the management API or the panel. It is counted apart from the notices about their own account. A notice about the email server is sent with the settings that apply after the change.

Each notice says what happened and when (UTC) and what to do if it was not the user: change the password, if they can still sign in, and contact an administrator. It has no link at all, so it cannot sign anyone in or reset anything, and it holds no password, code or token. A change leaves one notice. A single failed attempt leaves none. Audit events are the same as before.

- **Setting.** `security_notices` is `on` (the default) or `off`, per tenant and for the system realm, in the [settings API](management-api.md#settings-and-the-mfa-policy) and in the [configuration file](declarative-config.md#security-notices). A settings request that leaves it out keeps the current value.
- **No SMTP, no notice.** Without an SMTP server for the tenant or the system, nothing is queued and nothing fails. A user without an email address, a suspended and a deleted user get nothing.
- **A failing queue never fails the change.** The notice is queued after the change, in its own step. If that fails, Tugra logs `cannot queue a security notice` without the address and the change stands. A message that is already queued is sent at least once like every queued message, see [Email (SMTP)](installation.md#email-smtp).
- **A cap per user.** A user gets at most 5 notices in 10 minutes from one replica. More are dropped, and the first drop of a window is logged as `security notices of a user are limited, more are dropped`. A run of changes in a few seconds, such as many password changes, therefore fills no inbox and does not harm the reputation of the mail server, and the first notices already tell the user. The count is kept in memory per replica, so with several replicas the cap is that number times the number of replicas that handled the changes, and it starts again after a restart.
- **Mail with a link and notices.** When the email address of a user changes, mails with a link (verification, reset, invitation) that wait for the old address are dropped. Notices stay in the queue: they have no link, and a change that was made just before must still be told.
- **Command line.** `tugra mfa reset` queues its notice too. It is sent by the running server, so a reset on a host without a running server waits in the queue for up to 24 hours.

### Unusual sign-ins

A stolen password is often used from somewhere else. With the tenant setting `suspicious_sign_in`, Tugra remembers where users sign in from and says so when a sign-in is new. The setting is `off` (the default), `notify` or `step_up`, in the [settings API](management-api.md#settings-and-the-mfa-policy), the panel and the [configuration file](declarative-config.md#unusual-sign-ins). While it is `off`, nothing is stored.

- **Context.** A sign-in has a network (the client address cut to `/24` for IPv4 or `/48` for IPv6) and a browser label (family and system, such as `Firefox on Linux`; versions are left out, so an update changes nothing). A user has at most 20 contexts, kept for 90 days, see [Sign-in contexts](audit.md#sign-in-contexts). No GeoIP, no outside call.
- **Unusual.** A sign-in is unusual when its context is not known and the user had at least one known context. The first sign-in is never unusual. Two more signals count even from a known context: three or more wrong second-factor codes of the user in the 15 minutes before (`wrong_codes`), and a sign-in from a new context within an hour after a password reset (`after_password_reset`).
- **Where it is seen.** One check runs after a sign-in is complete, that is after the second factor, so a password alone leaves no context. It covers the password, social (browser and native), passkey and custom `login_url` sign-ins, the direct API and the panel. A personal access token is not a sign-in and is not covered.
- **Notify.** The user gets a [security notice](#security-notices) with the time, the network (such as `198.51.100.0/24`, never the address) and the browser, and the audit log gets [`signin.unusual`](audit.md). The notice follows the `security_notices` setting and its cap. It has no link, as every notice: it says that the user can see and end sessions on the account page. The metric is `tugra_unusual_sign_ins_total{action}`. One context gives one notice: the next sign-in from it is known.
- **Step up.** As `notify`, and a single sign-on session that has a second factor is not reused from a context that the user has not signed in from: the user signs in again and gives the factor again (`prompt=none` answers `login_required`). At the password step a user who has a factor is always asked, whatever the setting, and a user without one has nothing to give, so there it only notifies. There is no "remember me" in Tugra.
- **Direct API.** The caller of the direct API is your backend, not the end user. Send the end user's address as `ip` and the browser as `user_agent` in the sign-in, passkey, social and MFA requests. Without them nothing is evaluated and nothing is stored: the address of the backend is never used. On the browser pages and the panel the address comes from the request, with the `TUGRA_TRUSTED_PROXIES` setting, see [Client IP address](installation.md#client-ip-address).
- **Not implemented.** Failed password attempts before a success are not a signal, since the counters are cleared at the password step; wrong second-factor codes are.

### Invitations

An administrator invites a person by email with the [management API](management-api.md#invitations). The person follows the link, chooses a password and can sign in. There is no self-registration.

An invitation is a user in the state `invited` together with a link. Creating a user without a password with `POST .../users` gives an invited user too, without a link; inviting that address sends one.

The link opens `<issuer>/accept-invitation` in the built-in page. It works once, for 7 days unless the tenant setting or the invitation says otherwise (5 minutes to 30 days). A new message ends the older links. It is bound to the user and to the address that got it. Revoking the invitation, a change of the address and a change of the user's state end it. As with [email verification](#email-verification), opening the link uses nothing up and the page needs cookies.

Accepting sets the password, which follows the password rules, makes the user `active` and marks the email address as verified.

An application that asks for the password in its own UI can use the direct API: `POST <issuer>/invitations/accept` with `{"token": "...", "password": "..."}`, where `token` is the parameter of the link, the client authentication of `sign-in` and the `direct_sign_in` grant. It answers `204`, or `invalid_token` (400) for a link that does not work, `invalid_request` (400) for a password that the rules refuse, which leaves the link usable, or the client errors of `sign-in`. The link in the message always points at the built-in page.

Sending needs [SMTP settings](installation.md#email-smtp). At most 3 invitations an hour go to one address and 300 an hour in one tenant, counting resends. The system realm has no invitations.

### Consent

A client with `require_consent` gets tokens for a user only after the user agreed. It is off by default: an administrator registers every client, so set it for applications that are not your own. It needs the `authorization_code` grant and cannot be combined with `direct_sign_in`. It can be set in the panel, the [management API](management-api.md#clients-and-openid-connect) and the [configuration file](declarative-config.md).

After the sign-in (by any method, also on a [custom login page](#custom-login-page)) Tugra shows its own page, `<issuer>/consent`. It names the application and what each requested scope gives, and offers "Allow" and "Deny". The page also says that the application learns who the user is: its access token carries the id, name, username, email address, roles and permissions of the user whatever the scopes are (see [Access token claims](#access-token-claims)). "Deny" sends the browser back to the client with `access_denied` and stores nothing. The page belongs to the sign-in of the browser, works once and for 10 minutes, and has the same protection as the other built-in pages: no framing, a CSRF token and a check of the origin.

- The granted scopes are stored per user and client. The page is shown again only when the request asks for a scope that is not granted yet (the earlier ones stay), or with `prompt=consent`.
- With `prompt=none` and a scope that is not granted, the answer is `consent_required`.
- The grant is checked again when the code is exchanged and at every refresh. So after a revocation, or after `require_consent` was set for a client that users already use, the refresh gets `invalid_grant` and the client sends the user through the authorization endpoint again.
- The user removes access on the [account page](#account-page); an administrator lists and revokes the grants of a user in the panel or through the [management API](management-api.md#consents-of-a-user). Revoking ends the sessions, and so the refresh tokens, of that application for the user. Access tokens already issued stay valid until they expire.

While a rolling upgrade runs, a replica of the earlier version does not ask. Turn the setting on after every replica is upgraded.

### ID token and scopes

| Scope | Claims in the ID token and UserInfo |
|---|---|
| `openid` | `sub` |
| `profile` | `name`, `preferred_username`, `roles`, `permissions` (not with [roles only](#roles-only)), `metadata` |
| `email` | `email`, `email_verified` |
| `phone` | `phone_number`, `phone_number_verified`, if the user has a number and the [installation sends text messages](guides/sms.md). The number is in the ID token and UserInfo only, never in the access token. `phone_number_verified` is `false` until the user typed the code |
| `offline_access` | none; required to receive a refresh token through OpenID Connect. The session outlives the single sign-on session, see [Sessions and sign-out](#sessions-and-sign-out) |

The direct API returns a refresh token if the client holds the `refresh_token` grant and issues no ID token.

The ID token comes with the access token of the authorization code grant. It is a signed JWT (RS256, `typ: JWT`, same keys as the access token), it lives as long as the access token, and its audience is the client only:

```json
{
  "iss": "https://auth.example.com/t/acme",
  "sub": "8f1c...",
  "aud": "web",
  "exp": 1800000600,
  "iat": 1800000000,
  "auth_time": 1799999900,
  "nonce": "n-0S6_WzA2Mj",
  "sid": "5b2e...",
  "at_hash": "77QmUPtjPfzWtF2AnpK9RQ",
  "name": "Ada",
  "preferred_username": "ada",
  "roles": ["accountant"],
  "permissions": ["invoice:read"],
  "metadata": { "department": "finance" },
  "email": "ada@acme.com",
  "email_verified": false
}
```

- `auth_time` is when the user signed in, as the single sign-on session has it. `nonce` is the one of the authorization request and is left out if there was none. `sid` is the client session, the same as in the access token. `at_hash` is the left half of the SHA-256 hash of the access token.
- `amr` is the one of the access token. `acr` and `azp` are left out. Tugra does not use authentication context classes.
- The claims below `at_hash` follow the scopes, as in the table. A claim that has no value is left out: a user without a name has no `name`, and one without an email address has neither `email` nor `email_verified`. `roles` and `permissions` are read when the token is issued. They never carry a permission of Tugra (`tugra:`), and `metadata` holds only the keys of the tenant setting `token_metadata_claims`.
- A refresh issues a new ID token with the same `iss`, `sub`, `aud`, `sid` and `auth_time` and without a `nonce` (OpenID Connect Core 12.2). Its other claims are read again.

### UserInfo

`GET` or `POST <issuer>/userinfo` returns the claims of the table for the scopes of the sign-in, as JSON, and always `sub`. Send the access token of the sign-in as `Authorization: Bearer ...`. A `POST` may send it as the form field `access_token` instead (RFC 6750). A token in the URL is never read.

```bash
curl -H "Authorization: Bearer $ACCESS_TOKEN" https://auth.example.com/t/acme/userinfo
```

The token has to be an access token of this tenant for the audience of the client (its `audience` setting, or its `client_id`), signed with the keys of the issuer and not expired. The session it belongs to has to be open (an `offline_access` session stays open after the single sign-on session ran out), its user active and its client enabled. The scopes of the session have to include `openid`. The answer carries the data of the user as it is now, not as it was when the token was issued.

Everything else is `401` with `{"error": "invalid_token"}` and a `WWW-Authenticate: Bearer` challenge, without telling why: a token that is missing, malformed, expired or of another tenant, a token of the `client_credentials` grant (it has no user), a token for the management audience, an ID token, a token of a session that ended, and a token of a user or client that is gone or disabled. A session without `openid` (a sign-in of the direct API) gets `403` with `insufficient_scope`. A request with the token twice is `400` with `invalid_request`. Answers carry `Cache-Control: no-store`. Browsers may call the endpoint from the origins of the client's redirect URIs, see [Authorization code grant](#authorization-code-grant).

### End session endpoint

`GET` or `POST <issuer>/logout` is RP-initiated logout of OpenID Connect. Discovery names it as `end_session_endpoint`. The system realm has none. It takes these parameters, in the query of a `GET` or in a URL-encoded form of a `POST`. Each may appear once.

| Parameter | |
|---|---|
| `id_token_hint` | An ID token that Tugra issued to the client. It may have expired. |
| `client_id` | The client. Optional; if it comes with a hint, it has to be the client of the hint. |
| `post_logout_redirect_uri` | Where to send the browser afterwards. It has to be one of the client's `post_logout_redirect_uris` (exact match, as for redirect URIs). |
| `state` | Sent back as `state` in the redirect. Up to 512 printable characters. |

Other parameters (such as `ui_locales`) are ignored.

**With a valid hint** the sign-in ends at once: the single sign-on session that the hint's `sid` names, the sessions of all clients under it (also those with `offline_access`, and also if the sign-in ran out), and so their refresh tokens. If the browser holds the cookie of the same user's sign-in, it ends too and the cookie is cleared. Access tokens that were issued stay valid until they expire, but UserInfo refuses them. A hint is valid if it is an ID token of this issuer, signed with one of its keys, for an enabled client, and its `sid` and `sub` name a session of that client and user. The session may have ended already: ending it again is not an error.

**Without a valid hint** (no hint, or one that is not valid) nothing ends until the user agrees. The user gets a page with one button; the form is a `POST` protected by a CSRF token that is bound to the sign-in of the browser and to the fields of the form, and it is accepted only from pages of Tugra. If the browser holds no sign-in, there is nothing to end and the user is sent on without the page.

**Where the browser goes.** Only to an address that the client registered, and only if the request names the client: by a valid hint or by `client_id`. The address is checked before anything ends. An address that is not registered is `400` with a page, and nothing ends. An address without a client is ignored. After the sign-out the browser is sent to the address with `state` added (`302`, or `303` after a `POST`), or sees a page that says it is signed out if there is no address. The page carries the tenant's [branding](#branding). `Referrer-Policy: no-referrer` and `Cache-Control: no-store` are set.

Every sign-out through the endpoint is recorded as `session.end` with `via: logout` (see [audit.md](audit.md)). The endpoint writes no other state and needs no client secret.

```
https://auth.example.com/t/acme/logout?id_token_hint=$ID_TOKEN&post_logout_redirect_uri=https%3A%2F%2Fgrafana.example.com%2Flogin&state=abc
```

### Back-channel logout

[OpenID Connect Back-Channel Logout 1.0](https://openid.net/specs/openid-connect-backchannel-1_0.html) lets Tugra tell an application that a session of it ended, without the browser. Set `backchannel_logout_uri` on the client, and optionally `backchannel_logout_session_required`. Discovery then says `backchannel_logout_supported` and `backchannel_logout_session_supported`, both `true`.

**When.** A logout token is queued for every client session that ended and that had the `openid` scope, whatever ended it: the end session endpoint, the account page, an administrator, a password change, a user who is suspended or deleted, a refresh token that was used twice, a new sign-in that replaced the old one, and a sign-in that ran out. A session without `openid` has no ID token and so no `sid`, and a client session with `offline_access` stays open when the sign-in runs out: neither sends anything. The maintenance task finds a sign-in that ran out (idle or longest lifetime), so the token goes out up to one maintenance run (about a minute) late. There is one token per ended session, so one per client in the sign-in, and the client that started an RP-initiated logout gets one too.

**The request.** `POST` to the address, `Content-Type: application/x-www-form-urlencoded`, one field `logout_token`, `Cache-Control: no-store`. The token is a JWT signed with the keys of the tenant, with `typ` `logout+jwt` in its header and these claims: `iss`, `aud` (the client id), `iat`, `exp` (two minutes later), `jti`, `sub`, `sid` (the `sid` of the ID token of that session) and `events` with `http://schemas.openid.net/event/backchannel-logout` as an empty object. There is no `nonce`. Answer with any `2xx`. Check the signature, `iss`, `aud`, `typ`, `events`, that there is no `nonce`, and that `jti` is new.

**Delivery.** The queue is in PostgreSQL, so a restart loses nothing, and every replica works on it. Each attempt signs a new token (new `jti` and `iat`). The request goes through [outgoing requests](installation.md#outgoing-requests): the address is checked when it is saved and again at every call, a redirect is not followed, the answer is limited in size and time, and at most two requests per host run at once on a replica. A `2xx` is success. `408`, `429`, `5xx`, a timeout or a connection error is tried again after 10 s, 30 s, 1 min, 2 min and 4 min, but never later than 10 minutes after the session ended. Any other `4xx`, a redirect, a blocked address or an answer that is too large is final. Each result is recorded as `session.backchannel_logout_sent` or `_failed`, see [audit.md](audit.md). Each tenant holds at most 10000 waiting tokens; after that the oldest are dropped.

An application must treat the logout as best effort: a token can be lost after the retry window, so also let its own session run out.

### Revocation endpoint

`POST <issuer>/revoke` is token revocation (RFC 7009). Discovery names it as `revocation_endpoint`, with `revocation_endpoint_auth_methods_supported`. The system realm has one too. The body is `application/x-www-form-urlencoded` with `token` and, optionally, `token_type_hint`. The client authenticates as at the token endpoint: a confidential client with HTTP Basic or `client_secret` in the body, a public client with `client_id` only. Parameters in the URL are refused.

```bash
curl -u "$CLIENT_ID:$CLIENT_SECRET" -d token="$REFRESH_TOKEN" -d token_type_hint=refresh_token \
  https://auth.example.com/t/acme/revoke
```

- **Refresh token:** the session of the token ends, so no refresh token of the session works again, a token that was replaced already included, and UserInfo stops for its access tokens. Other sessions of the user, and the single sign-on session, stay. The answer is `200` with an empty body.
- **Access token:** it cannot be revoked, because it is verified from its signature without a call to Tugra. It stops working when it expires, at most 10 minutes, and UserInfo stops as soon as its session ends. A token with `token_type_hint=access_token`, or one that looks like a JWT (it has dots), gets `400` `unsupported_token_type`, so a client does not believe it is revoked. Only the shape is checked, so this tells nothing about whether the token is valid.
- **Everything else is `200`:** a token that does not exist, has ended, belongs to another client or to another tenant. Only the client a token was issued to can revoke it, and the answer gives no one else a hint that the token exists. An attempt with the token of another client is recorded in the audit log as a failure of the caller.
- Answers carry `Cache-Control: no-store`. Each client is allowed 300 requests in 5 minutes and each IP address 60, then `429` `too_many_attempts` with `Retry-After`. A request that cannot be authenticated gets `401` `invalid_client`.
- A browser may call the endpoint from an origin of the client's redirect URIs, as at the token endpoint.

### Refresh rules

- **Rotation:** every use returns a new refresh token and invalidates the old one.
- **Grace period:** for a few seconds, repeating the old token returns the same new token, which covers concurrent requests. The new token is kept encrypted for that period only.
- **Reuse detection:** after the grace period, using an old token ends the session.
- **Lifetimes:** a refresh token expires after `refresh_token_idle` without use. The session cannot be refreshed after `refresh_token_max`, whatever its use.
- **Sign-in:** a session with `offline_access` does not depend on the single sign-on session running out. A session of the browser flow without it cannot be refreshed after that, see [Sessions and sign-out](#sessions-and-sign-out).
- A refresh token belongs to the client it was issued to and works only for that client. Tugra deletes refresh tokens that are too old to be used, and forgets the encrypted successor after the grace period.

```bash
curl -u "$CLIENT_ID:$CLIENT_SECRET" -d grant_type=refresh_token -d refresh_token="$REFRESH_TOKEN" \
  https://auth.example.com/t/acme/oauth/token
```

The client needs the `refresh_token` grant. A public client sends `client_id` in the body and no secret. The answer has a new `access_token` and `refresh_token`. A `scope` may be left out; if sent, it has to name exactly the scopes of the session, otherwise the answer is `invalid_scope` and nothing is used up. A token that is unknown, expired, replaced, issued to another client or part of an ended session gets `invalid_grant`.
- Roles and permissions are read again on every refresh, so changes apply within one access token lifetime.

## Machine access

```
client_id + client_secret -> access token
```

Applications use the `client_credentials` grant. The token carries the roles assigned to the client and is verified the same way as a user token. There is no separate API key mechanism.

```bash
curl -u "$CLIENT_ID:$CLIENT_SECRET" -d grant_type=client_credentials https://auth.example.com/t/acme/oauth/token
```

The token endpoint is `<issuer>/oauth/token`. The client authenticates with HTTP Basic or with `client_id` and `client_secret` in the request body, never in the URL. A request with a `scope` is refused: a machine token takes its permissions from the client's roles. A browser may call the endpoint from another origin only as described under [Authorization code grant](#authorization-code-grant).

Personal access tokens, which end users would create for their own scripts, are not part of the first releases.

## Client capabilities

Each client lists what it may do. These are protocol capabilities, not an authorization model.

| Setting | Meaning |
|---|---|
| `grants` | any of `authorization_code`, `refresh_token`, `client_credentials`, `direct_sign_in` |
| `public` | no secret; only `authorization_code` with PKCE and `refresh_token` |
| `management_api` | may request tokens for the `tugra` audience |
| `audience` | `aud` of its access tokens |
| `redirect_uris` | where the authorization endpoint may send the browser back |
| `post_logout_redirect_uris` | where the end session endpoint may send the browser |
| `scopes` | the scopes the client may request |
| `backchannel_logout_uri` | where Tugra sends a logout token when a session of the client ends, see [Back-channel logout](#back-channel-logout) |
| `backchannel_logout_session_required` | the token must carry the `sid` (it always does; the flag is advertised to the application and needs the address) |
| `require_consent` | a user has to agree before the client gets tokens for them, see [Consent](#consent) |
| `login_url`, `login_client` | sign in at your own application, see [OpenID Connect](#openid-connect) |

The settings for OpenID Connect need the `authorization_code` grant. Their rules:

- A redirect URI is `https`, or `http` for `localhost`, `127.0.0.1` and `[::1]`. It has no fragment, user information or wildcard, and only printable ASCII. Custom schemes are not supported. A client has at most 20 URIs of each kind, 2048 characters each.
- The comparison is exact. Only a loopback URI may differ in its port, as RFC 8252 says, because a native app picks a free port.
- `require_consent` cannot be combined with `direct_sign_in`.
- Scopes are `openid`, `profile`, `email` and `offline_access`. A list needs `openid`, and `offline_access` needs the `refresh_token` grant. A client with no scopes can request none.
- A public client always needs PKCE. The management API shows it as `pkce_required`.
- `login_url` is checked like a redirect URI. It comes with `login_client`, a confidential client of the same tenant that is not the client itself. A client that is some other client's `login_client` cannot be deleted or made public.
- The secret of a `login_client` answers for who signed in, except for [users with a `tugra:` permission](#custom-login-page). So while a client names it, only a system administrator or the configuration file can change it: its settings, secrets and roles.
- Naming an existing client as `login_client` trusts everyone who holds one of its secrets. Use a client made for this, or replace its secrets first. The same applies after upgrading from 0.7.3 or earlier: there a tenant administrator could add a secret to a `login_client`, so replace the secrets of each one.
- The configuration file locks a client only if the file defines it. Define the `login_client` there too, so that the file also sets its secrets.
- Only a system administrator or the configuration file can set, change or remove `login_url`. A client of the system realm has none of these settings.

`direct_sign_in` enables Tugra's own sign-in API for a trusted backend. It is not the deprecated OAuth 2.0 password grant, and it is off unless a confidential client enables it.
