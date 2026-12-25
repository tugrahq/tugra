# Tugra as the SAML identity provider for a Shibboleth service provider

Tugra can be the identity provider (IdP) of applications that speak SAML 2.0 only. This guide connects a Shibboleth SP (the Apache or nginx module `shibd`, or the IIS filter). The rules that are the same for every application are in [Rules for every application](#rules-for-every-application) at the end. For a Nextcloud, see the [Nextcloud guide](saml-idp-nextcloud.md).

If your application can use OpenID Connect, use that instead: it is simpler and needs none of the points below. If you need logout from the application to end other sessions, Tugra is not the right IdP for it (see the end).

You need a Tugra tenant with a [management API](../management-api.md) client that has `tugra:clients:write`, and a Shibboleth SP version 3 or later that can reach the metadata of Tugra.

## 1. Find the addresses of Tugra

Pick the id of the application in Tugra, a slug such as `wiki`. Tugra then serves:

- Entity id of Tugra: `<public url>/t/<tenant>/saml/metadata`
- Single sign-on address: `<public url>/t/<tenant>/saml/wiki/sso`
- Metadata for this application: `<public url>/t/<tenant>/saml/wiki/idp-metadata`

`<public url>` is `TUGRA_PUBLIC_URL`. The metadata lists the single sign-on address with the **HTTP-Redirect** binding only. Tugra reads the request by the redirect binding and answers by the POST binding, to an address that you register. A service provider that sends its request by POST cannot use Tugra.

## 2. Register the application in Tugra

Give Tugra the metadata of the SP (the file at `https://<sp host>/Shibboleth.sso/Metadata`). It is read once, now; nothing reads it again by itself.

```bash
curl -sS -X POST "$TUGRA/api/v1/tenants/acme/saml-clients" \
  -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{
    "id": "wiki",
    "name": "Wiki",
    "metadata_url": "https://wiki.example.com/Shibboleth.sso/Metadata",
    "name_id_format": "persistent",
    "sign": "both",
    "attributes": [
      {"source": "email", "name": "urn:oid:0.9.2342.19200300.100.1.3", "friendly_name": "mail", "format": "uri"},
      {"source": "name", "name": "urn:oid:2.16.840.1.113730.3.1.241", "friendly_name": "displayName", "format": "uri"},
      {"source": "username", "name": "urn:oid:0.9.2342.19200300.100.1.1", "friendly_name": "uid", "format": "uri"},
      {"source": "roles", "name": "member", "format": "basic"}
    ],
    "required_roles": ["wiki-users"]
  }'
```

The answer has `idp_entity_id`, `idp_sso_url` and `idp_metadata_url`. `sign` is `assertion`, `response` or `both`; `both` is the safe choice. `required_roles` are role ids: a person needs at least one of them, checked at every sign-in. `session_seconds` (default 8 hours) limits how long the application may keep its own session.

An address that the application sends in the request (`AssertionConsumerServiceURL`) is used only if it is byte for byte one of the registered addresses. Any other address is refused and nothing is posted to it. To add an address, change the client with a `PUT`.

## 3. Configure the SP

In `shibboleth2.xml`:

```xml
<SSO entityID="<public url>/t/<tenant>/saml/metadata">SAML2</SSO>
<MetadataProvider type="XML" url="<public url>/t/<tenant>/saml/wiki/idp-metadata"
                  backingFilePath="tugra-metadata.xml" reloadInterval="86400"/>
```

Use `signing="true"` only if you also set `require_signed_requests` and give Tugra the certificate of the SP in `certificates`. In `attribute-map.xml` map the attribute names of step 2 to the names that your application reads. The attribute `mail` is released only if the user has an email address; an attribute without a value is left out, not sent empty.

## 4. Test

Open a protected page of the application. The SP sends the browser to Tugra, the user signs in (with the second factor, if the tenant needs it) and returns to the SP. In the audit log there is a `saml.sso` event with the id of the client, or a `saml.sso_failed` event with a `reason` (see [audit](../audit.md)). If it does not work, the reason tells which rule failed: `acs_mismatch` is the most frequent one.

## Rules for every application

- **Persistent name identifier.** The value is the user id of Tugra. It is the **same value for every application**, it is not made per application (not pairwise). Two applications that compare their identifiers can tell that two accounts are one person. If that matters to you, use `name_id_format: emailAddress` and accept that the email address is the identifier, or use OpenID Connect with a pairwise subject. With `emailAddress` Tugra releases only a verified address, records it at the first sign-in, and keeps sending that first address even if the user changes the address later. It refuses an account that would get an address recorded for another account.
- **Authentication context.** The assertion always says `PasswordProtectedTransport`, also when the user used a second factor. A request that asks for another context gets the status `NoAuthnContext`.
- **Sessions and logout.** There is no single logout. Disabling or deleting a user in Tugra ends the session of Tugra, but **not** the sessions that applications already made: they last until the application ends them or until `SessionNotOnOrAfter`. Keep `session_seconds` low for applications that need a fast cut-off.
- **`ForceAuthn`** makes Tugra ask the user to sign in again, with the second factor. **`IsPassive`** gets the status `NoPassive` unless a usable session exists.
- **Keys.** One certificate signs. Rotation publishes the next certificate before it signs, see the [management API](../management-api.md). Applications that pin the certificate have the publishing time to take the new one. Reread the metadata of Tugra when a certificate is prepared.
- **Fallback.** If an application does not work with these rules (it needs logout, IdP-initiated sign-in or encrypted assertions, which Tugra does not do), put a broker such as Keycloak or an OIDC-to-SAML proxy in front of it and let that broker sign in with Tugra by OpenID Connect.
