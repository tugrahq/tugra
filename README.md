# Tugra

A lightweight, self-hosted identity and access management service.

A *tuğra* was the official signature of an Ottoman sultan: the mark that showed a document was genuine and carried authority.

> **Status: early release, version 0.x.** It works: tenants, users, roles, sign-in through the HTTP API, OpenID Connect single sign-on with built-in pages, email verification, password reset and invitations, tokens, the management API and the YAML configuration. You can try it out and build against it. It is not stable yet. Between 0.x versions the API, the token claims and the configuration format may change, and every such change is announced in the release notes. We stay on 0.x until a security review is done. Feedback is welcome.
>
> To try it, follow the [installation guide](docs/installation.md). The image is `ghcr.io/tugrahq/tugra`. It also holds the start of the admin panel at `/admin/`, which has no screens yet.

## What it is for

You are building an application and need users, sign-in, roles and permissions, without operating a large identity platform or giving up control of your own user interface.

## What we are aiming for

- **Small.** One binary and a PostgreSQL database. The image is 23 MB, and the process uses about 20 MiB of memory when idle (see [sizing and benchmark](docs/sizing.md)).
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
| 1. Core (released as 0.x) | users, roles, tokens, HTTP API, YAML configuration, Docker |
| 2. OpenID Connect (done, in 0.x) | sign-in pages, single sign-on, email flows |
| 3. `v1.0` | admin panel, MFA, audit log viewer, Helm chart |
| Later | SAML, external identity providers, passkeys, SCIM, SDKs |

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
- Single sign-on: [Grafana](docs/guides/grafana.md), [Gitea](docs/guides/gitea.md), [oauth2-proxy](docs/guides/oauth2-proxy.md), [Argo CD](docs/guides/argocd.md)
- [Architecture](docs/architecture.md)
- [Sign-in and tokens](docs/tokens.md)
- [Management API](docs/management-api.md)
- [Audit events](docs/audit.md)
- [Declarative configuration](docs/declarative-config.md)
- [Design decisions](docs/decisions.md)
- [Example configuration](examples/tugra.yaml)

## Contributing

Questions, criticism and ideas are useful at this stage. Please open an issue. See [CONTRIBUTING.md](CONTRIBUTING.md).

To report a security problem, see [SECURITY.md](SECURITY.md).

## License

Tugra is licensed under the [Apache License 2.0](LICENSE). See also [NOTICE](NOTICE).

The license does not grant rights to the Tugra name or logo. See [TRADEMARK.md](TRADEMARK.md).
