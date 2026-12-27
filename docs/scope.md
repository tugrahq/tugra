# Scope

## What Tugra is

Tugra is a self-hosted identity and access management (IAM) service. It manages users, signs them in, and issues tokens that your applications verify on their own.

## Why

Existing solutions can be heavy to run, hard to configure, or hard to adapt to your own user interface. Tugra aims for a small footprint and a configuration you can read in one sitting and keep in Git.

## Goals

- Lightweight: low resource usage, one binary, one required dependency (PostgreSQL).
- Simple to configure: sensible defaults and few settings.
- Declarative: tenants, roles, permissions and clients can be defined in a YAML file.
- Two ways to integrate: a plain HTTP API, or standard OAuth 2.0 / OpenID Connect.
- Multi-tenant with strict isolation.

## Non-goals

- A theme engine or customizable UI framework for the sign-in page.
- Per-client role or permission models. Authorization belongs to the tenant.
- Shipping predefined roles or permissions. Every installation defines its own.
- Running PostgreSQL for you.

## Phases

Each phase is usable and testable on its own.

### Phase 1: Core

- Tenants, users, roles, permissions
- Password sign-in through the HTTP API
- Access and refresh tokens, sessions, discovery and JWKS
- `client_credentials` for machine access
- System realm and management API
- Declarative YAML configuration
- Rate limiting and temporary lockout
- Audit event recording
- Database migrations, health and metrics endpoints
- Docker image

Result: your backend can use Tugra through the API.

There is no admin panel yet, so the first access to an installation is a system client defined in the YAML file.

### Phase 2: OpenID Connect

- Authorization code flow with PKCE, ID token, UserInfo
- Single sign-on sessions and RP-initiated logout
- Built-in sign-in page and custom login URL support
- SMTP, password reset, invitations, email verification

Result: off-the-shelf applications such as Grafana or Argo CD can use Tugra for single sign-on.

Status: implemented and released. See the guides for [Grafana](guides/grafana.md), [Gitea](guides/gitea.md), [oauth2-proxy](guides/oauth2-proxy.md) and [Argo CD](guides/argocd.md), and the [conformance results](decisions.md#conformance-results).

### Phase 3: Admin panel and hardening

- Web admin panel
- Multi-factor authentication (TOTP)
- Audit log viewer
- Helm chart

Result: the first public release, `v1.0`.

Status: done. The admin panel, MFA (TOTP, with an enrolment code for the first factor under `required`), the audit log viewer and the Helm chart are released, with guides for backup and restore, signed images and charts, a sizing guide and a dashboard with alerts. An internal [security review](decisions.md#security-review-before-v10) ran before `v1.0`; an outside review is still welcome. [What v1.0 promises](decisions.md#what-v10-promises) and [versioning](versioning.md) say what is stable.

The sign-in API is designed for additional challenge steps from Phase 1, so MFA does not change it. The policy `mfa` (`off`, `optional` or `required`) is a setting of each tenant and of the system realm, in the management API and in the configuration file. It is `off` by default. [Turn on MFA](installation.md#turn-on-mfa) says how to roll it out.

### Later

External identity providers, with Google and Apple social login first, are the first item after v1.0.

- SAML
- External identity providers (Google, Azure AD, LDAP) and social login
- Passkeys
- Personal access tokens (long-lived keys that end users create)
- MFA recovery codes, phone verification
- Suspicious sign-in detection
- Optional Redis: decided no after load tests, see [decisions](decisions.md#redis)
- Language SDKs
- Multiple languages
- OpenID Certification (prepared in [certification.md](certification.md), not applied for)
- A hosted service
