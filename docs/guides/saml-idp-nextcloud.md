# Tugra as the SAML identity provider for Nextcloud

Nextcloud can sign users in through the app **SSO & SAML authentication**. This guide uses Tugra as its identity provider (IdP). The rules that are the same for every application (the name identifier, the session limits, no logout) are in [Rules for every application](saml-idp-shibboleth.md#rules-for-every-application). Prefer OpenID Connect (the app **OpenID Connect user backend**) if you can: it needs fewer settings.

You need a Tugra tenant with a [management API](../management-api.md) client that has `tugra:clients:write`, and a Nextcloud with the app installed (use the app of the Nextcloud project, not the "Use built-in SAML authentication" mode of older versions, which has another metadata).

## 1. Settings in Nextcloud

In **Administration settings**, **SSO & SAML authentication**, choose **Use built-in SAML authentication**. Fill in:

- **Attribute to map the UID to**: the name of the attribute that has the user name, for example `uid`.
- **Identity Provider Data, Identifier of the IdP entity**: `<public url>/t/<tenant>/saml/metadata`.
- **URL target of the IdP where the SP will send the Authentication Request**: `<public url>/t/<tenant>/saml/nextcloud/sso`.
- **Public X.509 certificate of the IdP**: the certificate of Tugra. Take it from `<public url>/t/<tenant>/saml/nextcloud/idp-metadata` (the `X509Certificate` with `use="signing"`).
- Leave **URL Location of the IdP where the SP will send the SLO Request** empty: Tugra has no logout service.
- **Security settings**: turn on **Indicates whether the `<samlp:AuthnRequest>` messages sent by this SP will be signed** only if you set `require_signed_requests` below. Turn on **Indicates a requirement for the `<samlp:Response>`, `<samlp:LogoutRequest>` and `<samlp:LogoutResponse>` elements received by this SP to be signed** and **...the `<saml:Assertion>` elements...** (Tugra signs both with `sign: both`). Do not turn on encryption.

Nextcloud sends its request by the HTTP-Redirect binding, which is the one that the Tugra metadata advertises.

## 2. Register Nextcloud in Tugra

Download the metadata of Nextcloud at the bottom of the SAML settings page (`https://<nextcloud>/apps/user_saml/saml/metadata`), or give its address:

```bash
curl -sS -X POST "$TUGRA/api/v1/tenants/acme/saml-clients" \
  -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{
    "id": "nextcloud",
    "name": "Nextcloud",
    "metadata_url": "https://cloud.example.com/apps/user_saml/saml/metadata",
    "name_id_format": "persistent",
    "sign": "both",
    "attributes": [
      {"source": "username", "name": "uid"},
      {"source": "email", "name": "email"},
      {"source": "name", "name": "displayName"},
      {"source": "roles", "name": "groups"}
    ],
    "session_seconds": 28800
  }'
```

Nextcloud has to take the attribute names of this list in its **Attribute mapping**: name `displayName`, email `email`, groups `groups`. The attribute `groups` carries the role ids of the user.

The metadata of Nextcloud names the address that receives the response (`.../apps/user_saml/saml/acs`). Tugra posts only to that registered address. If you move Nextcloud to another host name, change the client with a `PUT` first.

## 3. Test

Open Nextcloud in a private window. It sends you to Tugra, you sign in, and you return as the user. The audit event is `saml.sso` with the client id `nextcloud`. A `saml.sso_failed` event has a `reason`; `acs_mismatch` or `bad_request` mean that the entity id or the address in Nextcloud is not the registered one.

Note: Nextcloud keeps its own session. If you disable the user in Tugra, the user stays signed in at Nextcloud until that session ends. Disable the account in Nextcloud too (or use [SCIM](scim.md) if you connect it), and keep `session_seconds` low.
