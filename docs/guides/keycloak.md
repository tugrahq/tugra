# Sign in with Keycloak

A tenant can let people sign in with a Keycloak realm. Tugra is the OpenID Connect client of the realm. This guide uses the generic OpenID Connect provider of Tugra. The general rules are in [Sign in with a generic OpenID Connect provider](../social-login.md#generic-openid-connect-providers). The steps for Okta and other providers are the same: an issuer, a client id and a client secret.

## 1. Create the client in Keycloak

1. In the admin console choose the realm, **Clients**, **Create client**.
2. **Client type**: OpenID Connect. **Client ID**: for example `tugra`.
3. Turn **Client authentication** on and keep **Standard flow** on. Turn the other flows off.
4. **Valid redirect URIs**: the redirect address of the provider in Tugra:

   ```
   <public url>/t/<tenant>/login/social/<slug>/callback
   ```

   `<public url>` is `TUGRA_PUBLIC_URL`. `<slug>` is the key you give the provider in Tugra, for example `keycloak`.
5. Save. On the **Credentials** tab copy the **Client secret**.
6. On the **Advanced** tab set **Proof Key for Code Exchange Code Challenge Method** to `S256`. Tugra always sends PKCE.

The issuer is `https://<keycloak host>/realms/<realm>`. Check it: `curl https://<keycloak host>/realms/<realm>/.well-known/openid-configuration` has the same `issuer`. Tugra refuses a document whose `issuer` differs from the one you set, by one character.

## 2. Add the provider in Tugra

```bash
curl -sS -X PUT "$TUGRA/api/v1/tenants/acme/identity-providers/keycloak" \
  -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{
    "enabled": true,
    "client_id": "tugra",
    "client_secret": "<client secret>",
    "issuer": "https://keycloak.example.com/realms/staff",
    "button_label": "Staff login",
    "allow_sign_up": false
  }'
```

Or use the panel (**Settings, Sign-in providers**) or the [configuration file](../declarative-config.md#identity-providers). Then run **Test** in the panel, or `POST .../identity-providers/keycloak/test`.

## Things to know

- **Email verified.** Keycloak sends `email_verified` from the field of the user. Users that an administrator creates are often not verified: turn on **Email verified** for them, or let Tugra count the addresses of your domains as verified (`email_trust: allowed_domains`, see [the rules](../social-login.md#generic-openid-connect-providers)).
- **Algorithms.** Tugra accepts ID tokens signed with RS256, ES256 and PS256. Keycloak signs with RS256 by default.
- **Network.** Keycloak has to be reachable from Tugra on port 443 over HTTPS, at a public address. A Keycloak on a private network needs the operator of Tugra to allow it with `TUGRA_OUTBOUND_ALLOWED_HOSTS`, see [Outgoing requests](../installation.md#outgoing-requests). A tenant administrator cannot.
- **Linking.** See the notes in the [Entra ID guide](entra-id.md#things-to-know): they apply to every generic provider.
