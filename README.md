# Tugra

A lightweight, self-hosted identity and access management service.

A *tuğra* was the official signature of an Ottoman sultan: the mark that showed a document was genuine and carried authority.

> **Status: early development.** Nothing is usable yet. The documents in this repository describe what we are building. Feedback is welcome.

## What it is for

You are building an application and need users, sign-in, roles and permissions, without operating a large identity platform or giving up control of your own user interface.

## What we are aiming for

- **Small.** One binary and a PostgreSQL database.
- **Simple to configure.** Define tenants, roles, permissions and clients in one YAML file, or manage them in the admin panel.
- **Your UI or ours.** Call the HTTP API from your backend, or redirect to a minimal sign-in page with OpenID Connect.
- **Multi-tenant.** Each tenant has its own users, roles and signing keys.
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
| 1. Core | users, roles, tokens, HTTP API, YAML configuration, Docker |
| 2. OpenID Connect | sign-in pages, single sign-on, email flows |
| 3. `v1.0` | admin panel, MFA, audit log viewer, Helm chart |
| Later | SAML, external identity providers, passkeys, SCIM, SDKs |

Details are in [docs/scope.md](docs/scope.md).

## Documentation

- [Scope and phases](docs/scope.md)
- [Installation guide](docs/installation.md)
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

Tugra is licensed under [AGPL-3.0-or-later](LICENSE). If you modify it and offer it to others, including as a network service, you have to share your changes under the same license. Applications that talk to Tugra over its API or standard protocols are separate works.

The files under [examples/](examples/) are licensed under [Apache-2.0](examples/LICENSE), so you can copy them into your own projects.

The license does not grant rights to the Tugra name or logo.
