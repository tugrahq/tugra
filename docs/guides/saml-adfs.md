# Sign in with SAML at AD FS

A tenant can let people sign in through Active Directory Federation Services (AD FS) with SAML 2.0. Tugra is the service provider, AD FS is the identity provider, which AD FS calls the claims provider, and Tugra is a **relying party trust**. The rules that are the same for every provider are in [Sign in with SAML](../social-login.md#saml-providers).

You need an AD FS farm where you can add a relying party trust, and a Tugra tenant with a [management API](../management-api.md) client or the panel.

## 1. Choose the entity id and the slug

Use the address of the metadata of Tugra as the entity id:

```
<public url>/t/<tenant>/saml/<slug>/metadata
```

`<public url>` is `TUGRA_PUBLIC_URL`. `<slug>` is the key of the provider in Tugra, for example `adfs`. Both are fixed once people have signed in.

## 2. Add the relying party trust

1. In **AD FS Management** open **Relying Party Trusts**, **Add Relying Party Trust**, **Claims aware**.
2. Choose **Import data about the relying party published online or on a local network** and enter the address of the metadata of Tugra. AD FS needs to reach it, so the address has to be public. Or download the file `GET <public url>/t/<tenant>/saml/<slug>/metadata` and import it. Or choose **Enter data about the relying party manually**, choose **AD FS profile**, and enter the entity id as the **Relying party identifier** and `<public url>/t/<tenant>/login/saml/<slug>/acs` as the **SAML 2.0 SSO service URL** (the POST binding).
3. Choose an access control policy that lets the right people in.
4. Open the properties of the trust, tab **Advanced**, and choose **SHA-256** as the secure hash algorithm. Tugra refuses SHA-1.
5. Open **Edit Claim Issuance Policy**, **Add Rule**, **Send LDAP Attributes as Claims**. Map **E-Mail-Addresses** to **E-Mail Address**, and **Display-Name** to **Name**. Add the rule **Transform an Incoming Claim**: incoming **Windows account name** to outgoing **Name ID** with the format **Persistent Identifier** (or **Email**). Do not use the **Transient Identifier**: Tugra refuses it.
6. Make AD FS sign the assertion. If the endpoint of the trust shows that the response is signed, that is enough too. Unsigned responses are refused.

## 3. Add the provider in Tugra

AD FS publishes its metadata at `https://<adfs host>/FederationMetadata/2007-06/FederationMetadata.xml`.

```bash
curl -sS -X PUT "$TUGRA/api/v1/tenants/acme/identity-providers/adfs" \
  -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{
    "type": "saml",
    "enabled": true,
    "client_id": "<entity id from step 1>",
    "metadata_url": "https://adfs.contoso.example/FederationMetadata/2007-06/FederationMetadata.xml",
    "email_attribute": "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress",
    "button_label": "Contoso staff",
    "allowed_domains": ["contoso.example"],
    "email_trust": "allowed_domains"
  }'
```

An AD FS server is usually inside your network. Tugra calls only addresses that the installation allows ([outgoing requests](../installation.md#outgoing-requests)): ask the operator to add the host to `TUGRA_OUTBOUND_ALLOWED_HOSTS`, or paste the XML as `metadata_xml`. A pasted document is read once and not fetched again, so paste it again after AD FS rolls its signing certificate (it rolls it every year unless you turned automatic rollover off). The metadata of AD FS lists both the primary and the secondary certificate, and Tugra accepts either.

The metadata of AD FS has a `validUntil` date in the past if the farm is not kept up to date. Tugra does not use metadata that has expired.

Or use the panel: **Settings, Sign-in providers, Add a SAML provider**. Or the [configuration file](../declarative-config.md#identity-providers), key `identity_providers.saml.adfs`.

## 4. Try it

Open an application that sends `idp_hint=adfs`, or the sign-in page of the tenant, and choose the button. Start at Tugra: AD FS pages that start the sign-in themselves (IdP-initiated sign-in) are refused.

## When it does not work

See the table of reasons in the [Entra ID guide](saml-entra-id.md#when-it-does-not-work). With AD FS also check the event log **AD FS Admin** on the server: it names a relying party that AD FS does not know (the entity id differs) or a claims rule that failed.
