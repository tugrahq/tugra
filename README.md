# Tugra

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/brand/logo-dark.svg">
    <img src="docs/brand/logo.svg" alt="Tugra" width="320">
  </picture>
</p>

A lightweight, self-hosted identity and access management service.

A *tuğra* was the official signature of an Ottoman sultan: the mark that showed a document was genuine and carried authority.

> **Status: version 1.0.** Tugra is stable. What [docs/versioning.md](docs/versioning.md) lists as covered (the management API, the sign-in API, OAuth 2.0 and OpenID Connect behavior and token claims, the configuration file, environment variables, the command line, metrics, audit events, the Helm chart values and the image) does not break in `1.x`. A change that breaks needs `2.0`. Migrations only add inside a major version, so you can roll back one release. The latest release gets security fixes.
>
> Before `1.0` Tugra had an internal security review in two rounds, see [SECURITY.md](SECURITY.md#security-review). **An outside review has not been done** and is welcome. To try it, follow the quick start below, or the [installation guide](docs/installation.md). The image is `ghcr.io/tugrahq/tugra`. It holds the admin panel at `/admin/`. Feedback is welcome.

## Quick start

Try Tugra on your machine with Docker Compose: Tugra, PostgreSQL and a reverse proxy, with a certificate that the proxy makes for `localhost`. You need Docker with the Compose plugin (2.24 or newer), `git`, `openssl`, `curl` and `jq`, and nothing on the ports 80 and 443. The [Docker Compose guide](docs/guides/docker-compose.md) is the same for a real host and a real domain name.

<!-- x-release-please-start-version -->
<!-- runnable: quickstart -->
```bash
git clone --depth 1 --branch v1.6.1 https://github.com/tugrahq/tugra.git
cp -r tugra/examples/compose tugra-compose
cd tugra-compose
```
<!-- x-release-please-end -->

Make the settings, with random secrets, and start. The first start creates the administrator of `.env`:

<!-- runnable: quickstart -->
```bash
umask 077
cat > .env <<EOF
TUGRA_DOMAIN=localhost
TUGRA_ENCRYPTION_KEY=$(openssl rand -base64 32)
POSTGRES_PASSWORD=$(openssl rand -hex 24)
TUGRA_ADMIN_EMAIL=admin@example.com
TUGRA_ADMIN_PASSWORD=$(openssl rand -hex 16)
PROVISIONER_SECRET=$(openssl rand -hex 32)
EOF
```

<!-- runnable: quickstart retry=45 expect='"https://localhost/system"' -->
```bash
docker compose up -d
curl -sk https://localhost/system/.well-known/openid-configuration | jq .issuer
```

Then, in the admin panel:

1. Open <https://localhost/admin/>. Your browser warns about the certificate, which the proxy made for itself: continue. Sign in with `TUGRA_ADMIN_EMAIL` and `TUGRA_ADMIN_PASSWORD` of the file `.env`.
2. Open **Settings**, then **Tenants**, choose **Create tenant**, give it the id `acme` and the name `Acme`, and create it.
3. Open **Users**, choose the tenant `acme` in the list **Tenant**, choose **Create user**, and create the user `ada@acme.test` with a password of at least 12 characters.
4. Open **Clients**, choose the tenant `acme` in the list **Tenant** again (each screen starts with the system realm), choose **Create client**, give it the id `backend`, tick the grant `direct_sign_in` and create it. On its page choose **Add secret** and copy the secret: it is shown once.

<!-- runnable-step: panel -->

Your backend signs the user in with the secret of its client. Set `CLIENT_SECRET` to the secret that you copied, and `USER_EMAIL` and `USER_PASSWORD` to those of the user:

<!-- runnable: quickstart expect='"authenticated"' -->
```bash
curl -sk -u "backend:$CLIENT_SECRET" -H 'Content-Type: application/json' \
  -d "{\"login\":\"$USER_EMAIL\",\"password\":\"$USER_PASSWORD\",\"ip\":\"127.0.0.1\"}" \
  https://localhost/t/acme/sign-in | jq .status
```

The answer is `"authenticated"`, and the full answer has an access token that your services verify with the keys of the tenant (see [Sign-in and tokens](docs/tokens.md)). To stop and remove everything, run `docker compose down -v` in `tugra-compose`. For a real installation read the [Docker Compose guide](docs/guides/docker-compose.md), the [Helm chart](charts/tugra/README.md) or the [installation guide](docs/installation.md).

## What it is for

You are building an application and need users, sign-in, roles and permissions, without operating a large identity platform or giving up control of your own user interface.

## What we are aiming for

- **Small.** One binary and a PostgreSQL database. The image is 29 MB, and the process uses about 27 MiB of memory when idle (see [sizing and benchmark](docs/sizing.md)).
- **Simple to configure.** Define tenants, roles, permissions and clients in one YAML file, or manage them in the admin panel.
- **Your UI or ours.** Call the HTTP API from your backend, or redirect to a minimal sign-in page with OpenID Connect.
- **Multi-tenant.** Each tenant has its own users, roles and signing keys.
- **Second factor.** Optional or required TOTP per tenant and for system administrators.
- **No call per request.** Your services verify access tokens with the tenant's public keys.

## How it fits

```
your frontend -> your backend -> Tugra -> PostgreSQL

Grafana, Argo CD, ...  -- OpenID Connect -->  Tugra
```

A declarative configuration looks like this:

<!-- runnable: config file=tugra.yaml -->
```yaml
version: 1
tenants:
  - id: acme
    name: Acme Inc
    permissions: [invoice:read]
    roles:
      - id: accountant
        permissions: [invoice:read]
    clients:
      - id: backend
        secret: ${BACKEND_CLIENT_SECRET}
        grants: [client_credentials, direct_sign_in, refresh_token]
```

## Roadmap

| Phase | Contents |
|---|---|
| 1. Core (done) | users, roles, tokens, HTTP API, YAML configuration, Docker |
| 2. OpenID Connect (done) | sign-in pages, single sign-on, email flows |
| 3. Admin panel and hardening (done, `v1.0`) | admin panel, MFA, audit log viewer, Helm chart, security review |
| Later | more external identity providers (Google and Apple are [done](docs/social-login.md)), SAML, passkeys, SDKs |

Details are in [docs/scope.md](docs/scope.md).

## Documentation

- [Scope and phases](docs/scope.md)
- [Installation guide](docs/installation.md)
- [Sizing and benchmark](docs/sizing.md)
- [What happens when things go wrong](docs/resilience.md)
- [Dashboard and alerts](docs/observability.md) (Grafana, Prometheus)
- [Versioning, compatibility and upgrades](docs/versioning.md)
- Install with [Docker Compose](docs/guides/docker-compose.md), the [Helm chart](charts/tugra/README.md) or [Argo CD](docs/guides/argocd-install.md)
- [Backup, restore and a lost encryption key](docs/guides/backup-and-restore.md)
- Phone numbers: [verification by text message](docs/guides/sms.md)
- [Languages](docs/guides/languages.md) of the built-in pages, emails and admin panel: Chinese (Simplified), English, French, German, Japanese, Portuguese (Brazil), Russian, Spanish and Turkish
- Provisioning: [SCIM for Microsoft Entra ID and Okta](docs/guides/scim.md)
- Single sign-on: [Grafana](docs/guides/grafana.md), [Gitea](docs/guides/gitea.md), [oauth2-proxy](docs/guides/oauth2-proxy.md), [Argo CD](docs/guides/argocd.md)
- Sign in with: [Google and Apple](docs/social-login.md), [Microsoft Entra ID](docs/guides/entra-id.md), [Keycloak and other OpenID Connect providers](docs/guides/keycloak.md), SAML 2.0 at [Microsoft Entra ID](docs/guides/saml-entra-id.md) and [AD FS](docs/guides/saml-adfs.md); Tugra as the SAML identity provider for [Shibboleth](docs/guides/saml-idp-shibboleth.md) and [Nextcloud](docs/guides/saml-idp-nextcloud.md)
- [Architecture](docs/architecture.md)
- [Sign-in and tokens](docs/tokens.md)
- [Sign in with Google and Apple](docs/social-login.md)
- [Passkeys](docs/guides/passkeys.md)
- [Sign in with LDAP or Active Directory](docs/ldap-sign-in.md)
- [Management API](docs/management-api.md)
- [Audit events](docs/audit.md)
- [Declarative configuration](docs/declarative-config.md)
- [Design decisions](docs/decisions.md)
- [OpenID conformance and the plan for certification](docs/certification.md)
- [Example configuration](examples/tugra.yaml)

## Contributing

Questions, criticism and ideas are welcome. Please open an issue. See [CONTRIBUTING.md](CONTRIBUTING.md).

To report a security problem, see [SECURITY.md](SECURITY.md).

## License

Tugra is licensed under the [Apache License 2.0](LICENSE). See also [NOTICE](NOTICE).

The license does not grant rights to the Tugra name or logo. See [TRADEMARK.md](TRADEMARK.md).
