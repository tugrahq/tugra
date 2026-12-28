# Sign in with Microsoft Entra ID

A tenant can let people sign in with their Microsoft Entra ID (Azure AD) account. Tugra is the OpenID Connect client of your Entra ID tenant. This guide uses the generic OpenID Connect provider of Tugra. The general rules, such as linking and sign-up, are in [Sign in with a generic OpenID Connect provider](../social-login.md#generic-openid-connect-providers).

You need an Entra ID tenant where you can register an application, and a Tugra tenant with a [management API](../management-api.md) client or the panel.

## 1. Register the application in Entra ID

1. In the Azure portal open **Microsoft Entra ID**, **App registrations**, **New registration**.
2. Name it, for example "Tugra". Choose **Accounts in this organizational directory only** (single tenant). Tugra does not accept the multi-tenant issuers `common`, `organizations` and `consumers`.
3. Under **Redirect URI** choose the platform **Web** and enter the redirect address of the provider in Tugra:

   ```
   <public url>/t/<tenant>/login/social/<slug>/callback
   ```

   `<public url>` is `TUGRA_PUBLIC_URL`. `<slug>` is the key you give the provider in Tugra, for example `entra`. The panel and the `redirect_uri` of the API answer show the exact address.
4. Copy the **Application (client) ID** and the **Directory (tenant) ID** from the overview page.
5. Open **Certificates & secrets**, **New client secret**. Copy the **Value** at once. Entra ID shows it only once. Use the value, not the secret ID.
6. Open **Token configuration**, **Add optional claim**, token type **ID**. Add `email`, `xms_edov` and `auth_time` (without it, a request with `prompt=login` or `max_age` cannot sign in, see [Signing in again](../social-login.md#signing-in-again-promptlogin-and-max_age)). Accept the question about the Microsoft Graph permission. Entra ID does not send `email_verified`. Tugra reads `xms_edov` ("email domain owner verified") in its place.

## 2. Add the provider in Tugra

The issuer is `https://login.microsoftonline.com/<directory id>/v2.0`.

```bash
curl -sS -X PUT "$TUGRA/api/v1/tenants/acme/identity-providers/entra" \
  -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{
    "enabled": true,
    "client_id": "<application id>",
    "client_secret": "<secret value>",
    "issuer": "https://login.microsoftonline.com/<directory id>/v2.0",
    "button_label": "Contoso staff",
    "allow_sign_up": false
  }'
```

Or use the panel: **Settings, Sign-in providers, Add OpenID Connect provider**. Or the [configuration file](../declarative-config.md#identity-providers), key `identity_providers.oidc.entra`.

Test the settings before you tell anybody: **Test** in the panel, or `POST .../identity-providers/entra/test`. The answer is `{"ok": true}`, or `{"ok": false, "error": "<class>"}`.

## 3. Check

- The sign-in page of the tenant shows a button "Continue with Contoso staff".
- An application can start it with `idp_hint=entra`.
- A user signs in. Tugra creates the user if `allow_sign_up` is `true`.

## Things to know

- **Linking.** By default a person whose address belongs to an existing user is refused (`account_exists` in the audit log). The person signs in with the password and links the account on the account page. To link by address, set `link_by_email` and `allowed_domains`, see [the rules](../social-login.md#generic-openid-connect-providers). A user with a `tugra:` permission is never linked by address.
- **No `xms_edov`, no verified address.** If the ID token has neither `email_verified` nor `xms_edov`, the person cannot sign in. For an Entra ID tenant that you own you can set `email_trust` to `allowed_domains` and list your domains: Tugra then counts an address of those domains as verified. Do this only if the directory of the provider is authoritative for the domains.
- **Guest users** may have an address at another domain. List only the domains of your own tenant in `allowed_domains`.
- **Network.** Tugra calls `login.microsoftonline.com` over HTTPS on port 443, a public host. No setting is needed. If a firewall blocks outbound traffic, allow that host.
- **Native apps** cannot use the generic provider with the native sign-in. It works in the browser flow only.
