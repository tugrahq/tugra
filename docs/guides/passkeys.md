# Passkeys

A passkey is a credential that a user keeps on a device (a phone, a laptop, a security key) or in a password manager, and uses with a fingerprint, a face or a PIN. It cannot be phished: the browser gives it only to the site that it was made for. Tugra uses the standard WebAuthn, with the library [go-webauthn](https://github.com/go-webauthn/webauthn), see [the decision](../decisions.md#passkeys-webauthn).

Status: a user can add, list and remove passkeys on the account page, and an administrator can list and remove the passkeys of a user. Signing in with a passkey and using one as the second factor come in the second part of the feature; until then a passkey does not sign anybody in.

## What a user does

Open the account page of the tenant (`<TUGRA_PUBLIC_URL>/t/<tenant>/account`), section Passkeys.

1. Type the name of the new passkey (for example "Work laptop") and your password. A user without a password needs a sign-in that is younger than 10 minutes, as for linking an account.
2. Press **Add a passkey**, then **Make a passkey** on the next page. The browser asks for the device or the key.
3. The passkey is listed with its name, the date and when it was last used. A passkey that is marked *synced* can be on more than one device, for example in a password manager of the platform.

A user can have 10 passkeys. **Remove** needs the password too. Adding and removing writes the audit events `passkey.register` and `passkey.remove` and queues a [security notice](../tokens.md#security-notices) to the user.

What Tugra keeps: the credential id, the public key, the counter, the flags (user verified, backup eligible, backup state), the transports, the name, the dates and the relying party ID. It asks for no attestation, so it does not know the make of the device. Nothing that is kept can sign in.

## What an administrator does

- The user list and the user show `passkey_count`; the panel shows the count on the user screen.
- `GET /api/v1/tenants/{tenant}/users/{user}/passkeys` lists them and `DELETE .../passkeys/{passkey}` removes one, for example after a lost device. See [the management API](../management-api.md#passkeys). There is no call that shows key material.
- A deleted user loses every passkey, and so does an account that was never verified when someone links an identity to it.

## The public URL

The relying party ID is the host of `TUGRA_PUBLIC_URL`, and the origin is its scheme, host and port. A browser gives a passkey only to the host that it was made for, so **a change of the host breaks every passkey**. Tugra therefore refuses to start when a passkey was made for another host than the current one, and says which. To change the host: remove the passkeys first (users make new ones), or put the old host back. A change of the scheme or the port keeps the ID, but the origin must still be the one that users open, so run behind the same address.

One host serves all tenants, so a credential is scoped by the tenant in Tugra: a passkey of one tenant is not known in another, even for the same person.

## The browser pages

The account page needs no JavaScript, except the one page that makes a passkey. That page has one fixed script, named by its hash in the `Content-Security-Policy`, and no request of its own; the browser feature is turned on in the `Permissions-Policy` for that page only. A proxy must not rewrite these headers.
