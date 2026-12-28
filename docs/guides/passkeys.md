# Passkeys

A passkey is a credential that a user keeps on a device (a phone, a laptop, a security key) or in a password manager, and uses with a fingerprint, a face or a PIN. It cannot be phished: the browser gives it only to the site that it was made for. Tugra uses the standard WebAuthn, with the library [go-webauthn](https://github.com/go-webauthn/webauthn), see [the decision](../decisions.md#passkeys-webauthn).

Status: a passkey signs a user in (passwordless), and works as the second factor of a password sign-in. A user can add, list and remove passkeys on the account page, and an administrator can list and remove the passkeys of a user.

## What a user does

Open the account page of the tenant (`<TUGRA_PUBLIC_URL>/t/<tenant>/account`), section Passkeys.

1. Type the name of the new passkey (for example "Work laptop") and your password. A user without a password needs a sign-in that is younger than 10 minutes, as for linking an account.
2. Press **Add a passkey**, then **Make a passkey** on the next page. The browser asks for the device or the key.
3. The passkey is listed with its name, the date and when it was last used. A passkey that is marked *synced* can be on more than one device, for example in a password manager of the platform.

A user can have 10 passkeys. **Remove** needs the password too. Adding and removing writes the audit events `passkey.register` and `passkey.remove` and queues a [security notice](../tokens.md#security-notices) to the user.

What Tugra keeps: the credential id, the public key, the counter, the flags (user verified, backup eligible, backup state), the transports, the name, the dates and the relying party ID. It asks for no attestation, so it does not know the make of the device. 
## Signing in with a passkey

**In the browser.** The built-in sign-in page has the button **Sign in with a passkey**. The browser offers the passkeys of the site; the person picks one and checks themselves. If the authenticator checked the person (a fingerprint, a face, a PIN) that is the whole sign-in, and the tokens say `amr: ["hwk", "user", "mfa"]` (`swk` for a synced passkey). It counts as both factors, so a tenant with `mfa: required` does not ask for more. A passkey that did not check the person (some security keys) counts as one factor and the second step follows if the user has an authenticator app or the policy is `required`.

**The second factor.** A user who has a passkey is asked for a second step after the password: **Use a passkey**, or a code of the app or a recovery code if there is one. The tokens then say `amr: ["pwd", "hwk", "user", "mfa"]`. A passkey is not offered after a passkey. The rule is the same for every way in with a password:

- The admin panel asks for the passkey, for the system realm and for tenants. It never offers to set up an authenticator app instead.
- The direct API call `change-password` takes a code only, so a user whose only factor is a passkey gets `401 mfa_required` there and uses a password reset. Under `mfa: required`, a user without a factor gets `401 mfa_enrollment_required`.
- The account page changes the password of such a user only within 10 minutes of a sign-in that had the second factor.
- A reset of the second factor by an administrator or with `tugra mfa reset` removes the passkeys too.

**A custom screen (direct API).** Authenticate the client as for `/sign-in`, then:

1. `POST <issuer>/sign-in/passkey/options` with `{"ip": "..."}` (optional). The answer is `{"ceremony", "options", "expires_in"}`. Give `options` to `navigator.credentials.get()` (convert `challenge` and the ids from base64url to buffers, as the SDK of the browser needs) and keep `ceremony`.
2. `POST <issuer>/sign-in/passkey` with `{"passkey": {"ceremony", "credential"}, "audience": "...", "ip": "..."}`, where `credential` is the `PublicKeyCredential` as JSON (`id`, `rawId`, `type`, `response` with `authenticatorData`, `clientDataJSON`, `signature`, `userHandle`, all base64url). The answer is the one of `/sign-in`: tokens, or `{"status": "mfa_required"|"mfa_enrollment_required", "challenge": ...}` when a passkey that did not check the person needs a second step.

A wrong answer is `401 invalid_credentials` for every reason (an unknown, used or expired ceremony, a wrong origin, an unknown passkey, a passkey of another tenant, a suspended user). A ceremony works once. The same limit counts per client and address (`429 too_many_attempts`).

For a second factor in the direct API, a `mfa_required` answer has `"passkey": true` when the user has a passkey. Call `POST <issuer>/sign-in/mfa/passkey` with `{"challenge"}` to get `{"ceremony", "options"}`, then `POST <issuer>/sign-in/mfa` with `{"challenge", "passkey": {"ceremony", "credential"}}` in place of `code`. A wrong passkey leaves the challenge as it is.

If passkeys are off (a public URL whose host is an IP address), these calls answer `404 not_found`, and the sign-in page has no button.

## Copied keys

Each use raises the counter that the passkey keeps. A synced passkey reports 0 always, and is never refused for that. If a passkey that has used a counter reports one that is not higher than the last, a copy of the key may exist: the sign-in is refused, the passkey is marked (the account page says *It may have been copied*), a warning is logged and `passkey.sign_in` is audited with `reason: cloned`. Remove the passkey and add a new one.

## The last way to sign in

A passkey counts as a way to sign in. Removing the last way (no password, no linked account, no other passkey) is refused: `409 last_sign_in_method` in the management API, and a message on the account page.

## What an administrator does

- The user list and the user show `passkey_count`; the panel shows the count on the user screen.
- `GET /api/v1/tenants/{tenant}/users/{user}/passkeys` lists them and `DELETE .../passkeys/{passkey}` removes one, for example after a lost device. See [the management API](../management-api.md#passkeys). There is no call that shows key material.
- A deleted user loses every passkey, and so does an account that was never verified when someone links an identity to it.

## The public URL

The relying party ID is the host of `TUGRA_PUBLIC_URL`, and the origin is its scheme, host and port. A browser gives a passkey only to the host that it was made for, so **a change of the host breaks every passkey**. Tugra therefore refuses to start when a passkey was made for another host than the current one, and says which. To change the host: remove the passkeys first (users make new ones), or put the old host back. A change of the scheme or the port keeps the ID, but the origin must still be the one that users open, so run behind the same address.

One host serves all tenants, so a credential is scoped by the tenant in Tugra: a passkey of one tenant is not known in another, even for the same person.

## The browser pages

The account page needs no JavaScript, except the one page that makes a passkey. That page has one fixed script, named by its hash in the `Content-Security-Policy`, and no request of its own; the browser feature is turned on in the `Permissions-Policy` for that page only. A proxy must not rewrite these headers.
