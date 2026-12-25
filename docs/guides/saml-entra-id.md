# Sign in with SAML at Microsoft Entra ID

A tenant can let people sign in through a SAML 2.0 enterprise application at Microsoft Entra ID (Azure AD). Tugra is the service provider, Entra ID is the identity provider. If you want OpenID Connect at Entra ID instead, use the [Entra ID guide](entra-id.md). The rules that are the same for every provider, such as sign-up, linking and the second factor, are in [Sign in with SAML](../social-login.md#saml-providers).

You need an Entra ID tenant where you can add an enterprise application, and a Tugra tenant with a [management API](../management-api.md) client or the panel.

## 1. Choose the entity id and the slug

The entity id is a name for Tugra at this provider. Use the address of the metadata of Tugra, which the panel and the `sp_metadata_url` of the API show:

```
<public url>/t/<tenant>/saml/<slug>/metadata
```

`<public url>` is `TUGRA_PUBLIC_URL`. `<slug>` is the key you give the provider in Tugra, for example `entra-saml`. Both are fixed once people have signed in, so choose them first.

## 2. Add the application in Entra ID

1. In the Azure portal open **Microsoft Entra ID**, **Enterprise applications**, **New application**, **Create your own application**. Name it, for example "Tugra", and choose **Integrate any other application you don't find in the gallery (Non-gallery)**.
2. Open **Single sign-on**, then **SAML**. In **Basic SAML Configuration** enter:
   - **Identifier (Entity ID)**: the entity id from step 1.
   - **Reply URL (Assertion Consumer Service URL)**: `<public url>/t/<tenant>/login/saml/<slug>/acs`. The `acs_url` of the API shows it.
   - Leave **Sign on URL** and **Relay State** empty. Tugra starts every sign-in itself. Sign-in that starts at the **My Apps** page of Entra ID is not supported and is refused.
3. In **Attributes & Claims** keep the default claims. The address is `user.mail` (claim `http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress`) and the name is `user.displayname`. Tugra reads both. The unique user identifier (the NameID) should stay a value that does not change, such as `user.objectid` with the persistent format. Do not use the transient format: Tugra refuses it.
4. In **SAML Certificates** note the **App Federation Metadata Url**. Check that **Signing Option** is **Sign SAML assertion** or **Sign SAML response and assertion**, with the algorithm SHA-256. SHA-1 is refused.
5. Under **Users and groups** assign the people who may sign in.

## 3. Add the provider in Tugra

```bash
curl -sS -X PUT "$TUGRA/api/v1/tenants/acme/identity-providers/entra-saml" \
  -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{
    "type": "saml",
    "enabled": true,
    "client_id": "<entity id from step 1>",
    "metadata_url": "<App Federation Metadata Url>",
    "button_label": "Contoso staff",
    "allow_sign_up": false,
    "allowed_domains": ["contoso.example"],
    "email_trust": "allowed_domains"
  }'
```

Tugra fetches the metadata when you save, and again before a sign-in if the copy is older than 12 hours. A failure keeps the stored copy. The certificate of Entra ID rolls over without a change in Tugra: the metadata lists the new one before the old one ends. If the address of the metadata is not reachable from Tugra, paste the XML as `metadata_xml` instead and update it when the certificate changes.

Or use the panel: **Settings, Sign-in providers, Add a SAML provider**. Or the [configuration file](../declarative-config.md#identity-providers), key `identity_providers.saml.entra-saml`.

`email_trust: allowed_domains` with `allowed_domains` says that Entra ID is the authority for those domains, so the address counts as verified. Without it a SAML address is never verified, and a person who has an account here with that address cannot sign in until they link the identity on the account page.

`POST .../identity-providers/entra-saml/test` fetches the metadata again and says whether it works.

## 4. Try it

Open an application that sends `idp_hint=entra-saml`, or the sign-in page of the tenant, and choose the button. Entra ID asks the person to sign in, then sends them back to Tugra.

## When it does not work

The audit event `user.sign_in` has the `reason` of every failure, and the metric `tugra_social_sign_ins_total` counts it with `provider="saml"`.

| Reason | Usual cause |
|---|---|
| `signature_invalid` | The assertion is not signed, or by a certificate that is not in the metadata. Fetch the metadata again with the test call. |
| `response_invalid` | The response is not well formed, uses SHA-1, or is too large. |
| `assertion_invalid` | The audience is not the entity id, the reply URL is not the one above, the time is wrong (the clocks differ by more than a minute), or the response does not answer the request of this browser (for example it started at **My Apps**). |
| `assertion_replayed` | The same response was posted twice. |
| `provider_unavailable` | The stored metadata has expired and could not be fetched. |
| `account_exists` | The address belongs to a user here and the identity is not linked. The person links it on the account page, or you turn on `link_by_email` with `allowed_domains`. |
