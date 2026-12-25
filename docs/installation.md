# Installation guide

This guide goes from an empty database to a first access token, and then to a backend that verifies it. To sign users in to an off-the-shelf application with OpenID Connect, see [Single sign-on](#single-sign-on). It takes a few minutes and needs PostgreSQL 18, Go, `curl`, `jq` and `openssl`.

## 1. Get the binary or the image

Tugra follows semantic versioning from 1.0: the API, the token claims, the configuration file, the environment variables, the command line and the chart values do not break inside a major version. Read the release notes before you upgrade anyway. [Versioning, compatibility and upgrades](versioning.md) says what is covered, how to upgrade (also [from 0.14 to 1.0](versioning.md#upgrading-from-014-to-100)) and how to roll back.

Pull the image from the GitHub container registry. The tags are the version (`1.0.0`), the minor version (`1.0`) and `latest`. Pin a version in production, and [verify the signature](#verify-what-you-pull). The commands below use `1.0.0`: use the release that you want.

```bash
docker pull ghcr.io/tugrahq/tugra:1.0.0
```

Or build from source:

```bash
go build -o tugra ./cmd/tugra
```

This binary has no admin panel: `/admin/` says that it was not built. To include it, build it first with Node 24 or newer, then build the binary:

```bash
(cd web && npm ci --ignore-scripts && npm run build)
go build -o tugra ./cmd/tugra
```

A container image is built with `docker build -t tugra .`. Pass `--build-arg VERSION=1.0.0` to set the version it reports. `tugra --version` prints the version and `tugra version` the version, the commit and the version of Go; a build without a version is `dev`. `tugra config check <file>` checks a [configuration file](declarative-config.md#check-the-file-before-you-deploy-it) without a database.

The steps below use the binary. With the image, pass the same environment variables to `docker run`, mount the configuration file, and publish port 8080:

```bash
docker run --rm -p 8080:8080 \
  -e TUGRA_DATABASE_URL -e TUGRA_PUBLIC_URL -e TUGRA_ENCRYPTION_KEY \
  -e PROVISIONER_SECRET -e BACKEND_SECRET -e TUGRA_CONFIG=/tugra.yaml \
  -v "$PWD/tugra.yaml:/tugra.yaml:ro" \
  ghcr.io/tugrahq/tugra:1.0.0
```

From inside a container, the database is not `localhost`; use its address in `TUGRA_DATABASE_URL`.

### Docker Compose

For one host without Kubernetes, [Install Tugra with Docker Compose](guides/docker-compose.md) starts Tugra, PostgreSQL and Caddy (TLS) from [examples/compose](../examples/compose), with backups, upgrades and key rotation.

### Kubernetes

The [Helm chart](../charts/tugra/README.md) installs Tugra with several replicas, probes and a disruption budget. It does not run PostgreSQL, and it takes the database URL and the encryption key from Secrets that already exist (for example from Sealed Secrets). It never creates or shows a secret. Its Ingress publishes the sign-in and token endpoints, not `/metrics`.

```bash
helm install tugra oci://ghcr.io/tugrahq/charts/tugra --version <version> \
  --set publicUrl=https://id.example.com \
  --set database.existingSecret=tugra-database \
  --set encryption.existingSecret=tugra-encryption
```

To install with Argo CD, see [Install Tugra with Argo CD](guides/argocd-install.md).

The steps below describe the settings. The chart README says how each one is given to the chart. Every release publishes the chart to `oci://ghcr.io/tugrahq/charts/tugra`; its version is the Tugra version, and the image tag of the chart is the same. From a clone you can use `./charts/tugra` instead.

## 2. Create a database

Create an empty database and a user that owns it. Tugra creates its tables at startup.

<!-- runnable: installation -->
```bash
createdb tugra
```

### Behind PgBouncer

Tugra works behind PgBouncer in transaction pool mode (the pooler of CloudNativePG), with `auth_query` and TLS. After release 0.13.1 the migration lock is a row in the table `goose_lock` with a lease of 30 seconds that the holder renews, so replicas that start together take turns, no connection stays pinned and a replica that crashed frees the lock by itself. Release 0.13.1 and earlier took a session level advisory lock, which a pooler in transaction mode can lose or leave on a pooled connection: replicas could run the same migration at once (`duplicate key value violates unique constraint "pg_type_typname_nsp_index"`) and a lock could stay behind. Behind such a pooler, upgrade before you add replicas. During a rolling update from 0.13.1 or earlier, old and new replicas do not see each other's lock, but migrations only add and run once at start. What you need:

- PgBouncer 1.21 or newer, with `max_prepared_statements` above 0 (the default is 200 since 1.21). Tugra uses prepared statements. Older PgBouncer, or `max_prepared_statements = 0`, fails with `prepared statement ... already exists`. The modes of pgx that avoid prepared statements (`default_query_exec_mode=exec` or `simple_protocol`) do not work with Tugra either, so they are no way out.
- Tugra sets no session state: no `SET`, no `LISTEN`, no session level lock. Its advisory locks are transaction level. `/readyz` uses its own connection and only pings.

CI tests this every night (`scripts/pgbouncer/test.sh`): three replicas started at the same moment on an empty database and on one with pending migrations (applied by release 0.12.3 first), then sign-in, token, code exchange, refresh and UserInfo under load, behind PgBouncer 1.25.1 and 1.24.1 in transaction mode with a pool of 2 and TLS, in front of PostgreSQL 18. It fails on a failed start, a migration applied twice, a leaked advisory lock or an error in the logs.

## 3. Choose the settings

Settings that are needed before the database can be read come from environment variables. See [Bootstrap settings](architecture.md#bootstrap-settings) for all of them.

<!-- runnable: installation -->
```bash
export TUGRA_DATABASE_URL="postgres://localhost/tugra?sslmode=disable"
export TUGRA_PUBLIC_URL="http://localhost:8080"   # the URL that your users and backends use
export TUGRA_ENCRYPTION_KEY="$(openssl rand -base64 32)"
```

Keep `TUGRA_ENCRYPTION_KEY` and back it up: without it the stored secrets cannot be read, and Tugra does not start on a database that holds them. [Backup, restore and a lost encryption key](guides/backup-and-restore.md) says how. `TUGRA_PUBLIC_URL` becomes part of every token issuer, and its host is the relying party ID of every passkey, so choose it once: Tugra refuses to start with another host while passkeys exist (see [Passkeys](guides/passkeys.md#the-public-url)). Use `https` outside of a test.

## 4. Describe tenants and clients

The configuration file defines what is stable: tenants, roles, permissions and clients. [Declarative configuration](declarative-config.md) has the rules. This one has a tenant `acme`, a backend that signs users in, and a client of the system realm that creates users.

<!-- runnable: installation -->
```bash
export PROVISIONER_SECRET="$(openssl rand -hex 32)"
export BACKEND_SECRET="$(openssl rand -hex 32)"

cat > tugra.yaml <<'YAML'
version: 1
system:
  clients:
    - id: provisioner
      secret: ${PROVISIONER_SECRET}
      grants: [client_credentials]
      management_api: true
tenants:
  - id: acme
    name: Acme
    permissions: [invoice:read]
    roles:
      - id: accountant
        name: Accountant
        permissions: [invoice:read]
    clients:
      - id: backend
        name: Backend
        secret: ${BACKEND_SECRET}
        grants: [direct_sign_in]
YAML
export TUGRA_CONFIG="$PWD/tugra.yaml"
```

Secrets are never written into the file. `${NAME}` is replaced by the environment variable, and `${file:/path}` by the content of a file. A missing one stops startup.

## 5. Start

<!-- runnable: installation background ready=http://localhost:8080/readyz -->
```bash
./tugra
```

Tugra waits for the database, runs its migrations, applies the file, and listens on `:8080`. In another terminal:

<!-- runnable: installation expect='"status":"ok"' -->
```bash
curl -s localhost:8080/readyz      # {"status":"ok"}
```

A wrong configuration file stops startup with a message that names the line or the place in the file, such as `tenants[0] (acme)`, and never shows a secret.

The first start logs "there is no system administrator". That is fine here: this guide creates users with the client `provisioner`. To also have an administrator who can sign in, set `TUGRA_ADMIN_EMAIL` (or `TUGRA_ADMIN_USERNAME`) and `TUGRA_ADMIN_PASSWORD` before the first start; the account is created once and never changed by later starts.

## 6. Create a user

The management API needs an access token for the audience `tugra`. The client `provisioner` may ask for it:

<!-- runnable: installation -->
```bash
TOKEN=$(curl -s -u "provisioner:$PROVISIONER_SECRET" \
  -d grant_type=client_credentials -d audience=tugra \
  localhost:8080/system/oauth/token | jq -r .access_token)

USER_ID=$(curl -s -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"email":"ada@acme.com","name":"Ada","password":"correct horse battery"}' \
  localhost:8080/api/v1/tenants/acme/users | jq -r .id)

curl -s -X PUT -H "Authorization: Bearer $TOKEN" \
  localhost:8080/api/v1/tenants/acme/users/$USER_ID/roles/accountant
```

[Management API](management-api.md) lists the other endpoints.

## 7. Sign in and get a token

Your backend signs users in with the credentials of its client. The first token:

<!-- runnable: installation expect='"status": "authenticated"' -->
```bash
curl -s -u "backend:$BACKEND_SECRET" -H 'Content-Type: application/json' \
  -d '{"login":"ada@acme.com","password":"correct horse battery","ip":"127.0.0.1"}' \
  localhost:8080/t/acme/sign-in | jq
```

The answer has `"status": "authenticated"` and an `access_token`. [Tokens](tokens.md) describes its claims. A password in a shell history is for this test only.

## 8. Verify the token in your backend

[examples/backend](../examples/backend) is a small backend that does both steps: `POST /login` signs a user in, and `GET /invoices` verifies the access token without calling Tugra. It checks the signature with the public keys of the tenant, the `typ` header, the issuer, the audience and the expiry.

```bash
TUGRA_ISSUER=http://localhost:8080/t/acme CLIENT_ID=backend CLIENT_SECRET=$BACKEND_SECRET \
  go run ./examples/backend/cmd/backend &

ACCESS=$(curl -s -d '{"login":"ada@acme.com","password":"correct horse battery"}' localhost:9000/login | jq -r .access_token)
curl -s -H "Authorization: Bearer $ACCESS" localhost:9000/invoices
```

## Single sign-on

An application that speaks OpenID Connect needs three things from Tugra:

1. A client with the `authorization_code` grant, its `redirect_uris` and `scopes`, and a secret unless it is public. See [Client capabilities](tokens.md#client-capabilities).
2. The issuer, `<TUGRA_PUBLIC_URL>/t/<tenant>`. Endpoints and keys are in `<issuer>/.well-known/openid-configuration`.
3. The mapping of the claim `roles` to the roles of the application. It comes with the scope `profile`.

Users sign in on the built-in page of the tenant, or on [your own page](tokens.md#custom-login-page). A tenant can also offer [Google and Apple](social-login.md): Tugra then needs outbound HTTPS to `accounts.google.com`, `oauth2.googleapis.com`, `www.googleapis.com` and `appleid.apple.com`. Use `https`, except for a test on the loopback address. For [invitations](tokens.md#invitations) and [password reset](tokens.md#password-reset) by email, set up [SMTP](#email-smtp). Step-by-step guides: [Grafana](guides/grafana.md), [Gitea](guides/gitea.md), [oauth2-proxy](guides/oauth2-proxy.md), [Argo CD](guides/argocd.md).

## Operating it

- **Probes:** `/healthz` says the process runs, `/readyz` that the database answers. `/readyz` uses one connection of its own (a pool of 1, with a 2 second limit), not one of the pool of the requests, so a busy replica stays ready as long as the database answers, and it is unready when the database is down or stalled. Count that connection per replica when you size `max_connections` or the client limit of PgBouncer; see [database connections](sizing.md#database-connections).
- **Metrics:** Prometheus scrapes `/metrics`. See [Metrics](#metrics).
- **TLS and exposure:** Tugra speaks HTTP. Put a reverse proxy in front of it and terminate TLS there. See [Exposure](#exposure).
- **Upgrades:** [Versioning, compatibility and upgrades](versioning.md#upgrading) says which versions you can upgrade from, and how to roll back.
- **Sizing:** [Sizing and benchmark](sizing.md) has the memory, the throughput, the number of replicas and the database connections.
- **Replicas:** run as many as you need against the same database. Migrations (a lock in the table `goose_lock`, see [Behind PgBouncer](#behind-pgbouncer)) and the configuration file (a transaction level advisory lock) are applied by one replica at a time, and a replica does not listen before it has finished, so give the startup probe time. The Helm chart does this.
- **Backups:** back up the database and keep `TUGRA_ENCRYPTION_KEY` apart from it. [Backup, restore and a lost encryption key](guides/backup-and-restore.md) has the restore steps, what a lost key costs, and the test that CI runs.
- **Encryption key:** `TUGRA_ENCRYPTION_KEY` encrypts the stored secrets. It is 32 random bytes in base64 (`openssl rand -base64 32`). Tugra refuses to start with a key that is obviously not random: all bytes the same, such as all zeros, or fewer than 16 different byte values. A key from `openssl rand` is never refused. A key like that that is in use is replaced by [rotation](#rotating-the-encryption-key). Store it in a secret manager and in your backups. Every replica needs the same keys. At startup Tugra checks that every stored signing key, TOTP secret, SMTP password and queued email was encrypted with a configured key. If one was not, it stops before it listens and says how many of each, see [A key that does not fit](guides/backup-and-restore.md#a-key-that-does-not-fit). Configure the old key again to recover. To change the key, follow [Rotating the encryption key](#rotating-the-encryption-key).
- **Logs:** structured JSON on standard output.

## Verify what you pull

The release workflow of this repository signs the container image and the Helm chart with [Sigstore](https://docs.sigstore.dev/) keyless signing, and publishes a software bill of materials (SBOM) and a build provenance for the image. A valid signature shows that the artifact was pushed by that workflow, from this repository, and not by somebody who got hold of a registry password. You need [cosign](https://docs.sigstore.dev/cosign/system_config/installation/) 3.1 or newer. For the provenance you also need the [GitHub CLI](https://cli.github.com/).

The identity in the signature is the workflow file and the branch that ran it, and the issuer is the token service of GitHub Actions. A release of the latest minor line is made on `main`. A security fix for the previous minor line is made on the branch `release/X.Y` of that line (see [Support](versioning.md#support)), so it is signed with the identity of that branch. These are the values to check, and the only ones to trust:

```bash
export VERSION=1.0.0   # the release that you pull, without a leading v
export IDENTITY_REGEXP='^https://github\.com/tugrahq/tugra/\.github/workflows/release-please\.yml@refs/heads/(main|release/[0-9]+\.[0-9]+)$'
export ISSUER=https://token.actions.githubusercontent.com
```

The expression accepts `main` and the branches `release/X.Y` of this repository, and nothing else. To be stricter, name the branch of the release that you pull with `--certificate-identity` and the whole identity: `https://github.com/tugrahq/tugra/.github/workflows/release-please.yml@refs/heads/main` for a release of the latest minor line, `...@refs/heads/release/1.1` for a patch of the line 1.1 that was made after `1.2.0`.

**Image.** The signature is on the digest of the image. `cosign verify` prints the digest that it verified, so use that digest and not the tag, which can move:

```bash
cosign verify "ghcr.io/tugrahq/tugra:${VERSION}" \
  --certificate-identity-regexp "$IDENTITY_REGEXP" --certificate-oidc-issuer "$ISSUER" \
  | jq -r '.[0].critical.image."docker-manifest-digest"'
# sha256:...   (it also prints that the claims and the certificate were verified)
docker pull "ghcr.io/tugrahq/tugra@sha256:..."
```

**Chart.** The same command verifies the chart. The chart installs the image of its own version; to run exactly the image that you verified, give its digest as `image.digest`, and the chart uses `image.tag@image.digest`:

```bash
cosign verify "ghcr.io/tugrahq/charts/tugra:${VERSION}" \
  --certificate-identity-regexp "$IDENTITY_REGEXP" --certificate-oidc-issuer "$ISSUER" > /dev/null
helm install tugra "oci://ghcr.io/tugrahq/charts/tugra" --version "$VERSION" \
  --set image.digest=sha256:... \
  --set publicUrl=https://id.example.com \
  --set database.existingSecret=tugra-database \
  --set encryption.existingSecret=tugra-encryption
```

A signature check that fails exits with a non-zero status and prints why: no signature found, or a certificate whose identity or issuer is not the one above. Do not run an image whose check fails.

**SBOM.** Every release has one SPDX file per platform, `tugra-${VERSION}-linux-amd64.spdx.json` and `tugra-${VERSION}-linux-arm64.spdx.json`, attached to the [release](https://github.com/tugrahq/tugra/releases), each with a signature bundle (`.sigstore.json`). The image also holds the SBOM and the provenance that BuildKit made, and the signature of the image covers them:

```bash
cosign verify-blob "tugra-${VERSION}-linux-amd64.spdx.json" \
  --bundle "tugra-${VERSION}-linux-amd64.spdx.json.sigstore.json" \
  --certificate-identity-regexp "$IDENTITY_REGEXP" --certificate-oidc-issuer "$ISSUER"
# Verified OK

docker buildx imagetools inspect "ghcr.io/tugrahq/tugra@sha256:..." --format '{{ json .SBOM }}'
```

**Provenance.** The build provenance is an attestation of GitHub (SLSA, signed through Sigstore) that says which commit and workflow built the image. Verify it with the GitHub CLI; `tugra-${VERSION}.provenance.intoto.jsonl` on the release is the same attestation for use without a network (`gh attestation verify ... --bundle <file>`):

```bash
gh attestation verify "oci://ghcr.io/tugrahq/tugra:${VERSION}" --repo tugrahq/tugra \
  --signer-workflow tugrahq/tugra/.github/workflows/release-please.yml
```

Releases that were published before signing was added have no signature, no SBOM file and no provenance. Every new release is pulled from the registry and checked with the commands above by the workflow `release-verify.yml`; a release that fails gets the note "Not verified" at the top of its notes.

The licenses of everything inside the image are in [`THIRD_PARTY_LICENSES.md`](../THIRD_PARTY_LICENSES.md), also in the image as `/licenses/THIRD_PARTY_LICENSES.md`. CI checks that each Go package of the binary and each npm package of the panel has one of these licenses: MIT, BSD-2-Clause, BSD-3-Clause, Apache-2.0, ISC, 0BSD, Unlicense, and MPL-2.0 for build tools of the panel only.

## Audit retention

Audit events are kept without limit, and Tugra logs a hint about it at startup. Set a retention for an instance that is open to the internet. To delete old ones, set `TUGRA_AUDIT_RETENTION_DAYS` (30 to 36500) on every replica. Tugra logs `audit events are deleted after the retention` at startup, and `audit events purged` with the count and the cut-off time for each run that deleted events. See [Retention](audit.md#retention). The first start of a release with the index `audit_events_by_age` builds it without blocking writes.

## Reset the second factor of a system administrator

A system administrator who lost the device cannot be reset through the management API, which refuses users of the system realm. Run the command instead, on the host or in the container, with the environment of the server:

```bash
tugra mfa reset <login>
# in a container (the image has no shell, so give the command directly):
docker exec tugra /tugra mfa reset admin
kubectl exec deploy/tugra -- /tugra mfa reset admin
```

`<login>` is the email address or username of a user of the system realm. A user of a tenant is not found; reset them with `DELETE /api/v1/tenants/{tenant}/users/{user}/mfa`.

- The command removes the second factor, clears the lockout of wrong codes and ends every session of the user. It prints the user id, never a secret.
- It reads `TUGRA_DATABASE_URL` and `TUGRA_ENCRYPTION_KEY` (and the decrypt keys), like the server. It runs no migrations and does not apply the configuration file, so run it against a database that the server has migrated.
- It writes the event `user.mfa_reset` with the actor type `command_line`. Whoever can run it can reach the database, so protect that access as you protect the database.
- Exit code `1` with a message: no such user, the user has no second factor, or the database cannot be reached. Exit code `2`: wrong arguments.

## Issue an enrolment code for a system administrator

Under the policy `required`, a system administrator without a second factor needs an enrolment code besides the password. The system realm has no email, so the code comes from the command line, on the host or in the container, with the environment of the server:

```bash
tugra mfa enrol-code <login>
docker exec tugra /tugra mfa enrol-code admin
kubectl exec deploy/tugra -- /tugra mfa enrol-code admin
```

It prints the code once and stores only a keyed hash. The code works once, for 10 minutes. Exit code `1` with a message: no such user in the system realm, the user has a second factor already, or the database cannot be reached. It writes the event `user.mfa_enrol_code_issue` with the actor type `command_line`.

## Turn on MFA

The policy `mfa` is `off`, `optional` or `required`. It is a setting of each tenant and of the system realm: set it with `PUT /api/v1/tenants/{tenant}/settings` (the tenant `system` for the system realm) or in the [configuration file](declarative-config.md#mfa-policy-and-system-settings). A user who has a second factor is always asked for it, whatever the policy says.

| Policy | A user without a factor | Setting one up |
|---|---|---|
| `off` | signs in with the password | refused |
| `optional` | signs in with the password | the user can |
| `required` | can only set one up, then signs in | the user must, and cannot remove it later |

Upgrading: a replica of the previous release does not know the policy, and lets users in with a password alone. Update every replica first, and set a policy only when none of the old ones is left. The same holds for a file that has `mfa` or `system.settings`: an old replica refuses it at startup.

Under `required`, a password alone does not set up the first factor. A user without a factor needs a one-time **enrolment code** besides the password, so a person who only knows the password cannot plant a factor and lock the user out. What users see after the password:

- A page (or, in the application, the answer `mfa_enrollment_required` with `"proof": "enrolment_code"`) that asks for the code. A button sends the code to the verified email address of the user, and a field takes it. The code has eight digits, works for 10 minutes and once, and 5 wrong tries discard it.
- Then the usual set-up: the key and the QR code, and a code of the app.
- A user who was invited sets up the factor right after accepting the invitation, with no code, because the invitation proved the address.

What administrators do:

- For a user who cannot get email (the address is not verified, or the tenant has no working [email server](#email-smtp)): open the user in the admin panel, choose **Enrolment code** in the section Second factor and confirm, or call `POST /api/v1/tenants/{tenant}/users/{user}/mfa/enrolment-code` (needs `tugra:users:write`, see the [management API](management-api.md#enrolment-code)). Tugra shows the code once. Give it to the user over a channel that you trust: in person, or by a call that you start, and not over the email of the account that you are protecting.
- For a system administrator, who has no email in the system realm: `tugra mfa enrol-code <login>` on the host, in the same way as the reset above. It prints the code once and records the event `user.mfa_enrol_code_issue` with the actor type `command_line`.
- Watch `user.mfa_enrol_proof`, `user.mfa_enrol_code_send` and `user.mfa_enrol_code_issue` in the audit log. A run of `user.mfa_enrol_proof` failures, or of `user.mfa_enroll` failures with the reason `enrolment_code_required`, for a user who did not ask, means that somebody has the password.

Rolling out `required` safely:

1. Set `optional` first. Users set up a factor in your application, or on the page `/t/<tenant>/account/mfa` after a browser sign-in. Watch `user.mfa_enroll` in the audit log, and ask users who have not.
2. Set up as many factors as you can before `required`. It is no longer a risk to leave some for later: under `required`, a user without a factor needs an enrolment code, so a stolen password does not give the account. But users who enrolled under `optional` need nothing at the switch, and the others need an email or an administrator at their next sign-in. Check that the email server works (send the test message in the panel) and that the addresses are verified, so that most users can get the code themselves.
3. Set `required`. Sessions that exist are not ended: refresh tokens keep working until they expire, and access tokens until their end. A browser sign-in session without a second factor is asked again at the next authorization. A new sign-in asks for the factor. To make everybody sign in again, end the sessions of the users through the management API.
4. A user who lost the device is reset by someone with `tugra:users:write` (`DELETE /api/v1/tenants/{tenant}/users/{user}/mfa`). At the next sign-in they need an enrolment code to set up a new factor, by email or from the same administrator. The reset also discards a code that was issued earlier.
5. Clients with the grant `client_credentials`, such as the provisioner of the examples, are not users and are not affected.
6. A policy from the configuration file is locked. If you set `required` there and get it wrong, edit the file and restart. The API cannot change it.

Before the system realm is set to `required`: make sure every system administrator has set up a factor (system administrators are not reset through the API), and that you can run `tugra mfa reset <login>` and `tugra mfa enrol-code <login>` on the server, as [described above](#reset-the-second-factor-of-a-system-administrator). The last administrator who loses the device is recovered with that command; the command removes the factor, and under `required` the administrator runs `tugra mfa enrol-code <login>`, gives the code to the person, and they set up a new factor at the next sign-in. Keep the way to run it, and test it with a spare administrator first. Clients of the system realm with `client_credentials` keep working.

## Rotating the encryption key

`TUGRA_ENCRYPTION_KEY` encrypts. `TUGRA_ENCRYPTION_DECRYPT_KEYS` is a list of further keys, separated by commas, that only decrypt. Each stored value records which key encrypted it.

A rolling update runs old and new replicas at the same time, so a key must be readable everywhere before it encrypts anything. Do the steps in order, and wait until every replica runs the new settings before the next one. All replicas must first run a release that has `TUGRA_ENCRYPTION_DECRYPT_KEYS`.

1. Make the new key with `openssl rand -base64 32` and back it up. Keep the old key as `TUGRA_ENCRYPTION_KEY` and add the new one: `TUGRA_ENCRYPTION_DECRYPT_KEYS=<new>`. Roll out.
2. Swap them: `TUGRA_ENCRYPTION_KEY=<new>`, `TUGRA_ENCRYPTION_DECRYPT_KEYS=<old>`. Roll out. Tugra now encrypts with the new key, and each replica re-encrypts the stored signing keys, SMTP passwords, LDAP bind passwords, queued emails and TOTP secrets once a minute. It logs `re-encrypted stored secrets with the current encryption key`.
3. Wait until `tugra_encryption_values_pending` is `0` on every replica, and at least one hour, so that open sign-in and sign-out pages are used or have expired. A number above `0` that does not fall means that a value is under a key that is not configured, or cannot be read; the log names it, and a replica that starts then stops at the [key check](guides/backup-and-restore.md#a-key-that-does-not-fit).
4. Remove `TUGRA_ENCRYPTION_DECRYPT_KEYS`. Roll out.

If the current key is refused as too weak, Tugra does not start with it as `TUGRA_ENCRYPTION_KEY`, so step 1 is not possible. Stop all replicas, make the new key, and start with step 2: `TUGRA_ENCRYPTION_KEY=<new>`, `TUGRA_ENCRYPTION_DECRYPT_KEYS=<old>`. A key in `TUGRA_ENCRYPTION_DECRYPT_KEYS` is not checked for strength. Then go on with steps 3 and 4.

Notes:

- After step 2, a replica that knows only the old key cannot read the stored values. To go back, keep both keys and swap them again.
- Do not skip step 1, also with one replica: during a rolling update the old replica still runs while the new one starts.
- Database backups made before step 3 need the old key. Keep it as long as you keep them, see [Keys and old dumps](guides/backup-and-restore.md#keys-and-old-dumps).
- The rate limit counters are keyed with the current key. Step 2 resets them: lockouts in effect end, and while replicas of step 1 and step 2 run together, each group counts on its own.
- Forms of the sign-in and sign-out pages are accepted with any configured key, so they keep working during the rotation.
- Recovery codes are stored only as a hash keyed from the encryption key, so they are not re-encrypted. When step 4 removes the old key, recovery codes made under it stop working. Before step 4, ask users to make new codes on their account page (the page shows how many are left), or accept that users who lose their app need an administrator's reset.
- Releases before the one that added TOTP factors do not know their secrets. Start a rotation only when every replica runs a release that does.
- Sealed refresh token successors live only a few seconds. They are not re-encrypted.
- Re-encryption does not change the secrets themselves. If the old key leaked together with the database, also [rotate the signing keys](tokens.md#verifying-access-tokens) and change the other stored secrets.

## Email (SMTP)

Tugra stores one SMTP server for the system and, if wanted, one for each tenant. A tenant without its own uses the one of the system. Set them in the [configuration file](declarative-config.md#smtp) or with the [management API](management-api.md#smtp). Tugra sends the test message of the API, the [security notices](tokens.md#security-notices) and the links of [email verification](tokens.md#email-verification), [password reset](tokens.md#password-reset) and [invitations](tokens.md#invitations).

The emails of the flows are not sent during a request. They wait in a queue in the database, encrypted, and every replica sends from it. A message that fails is tried again after 30 seconds, 2, 10 and 30 minutes and 2 hours, then given up. It is never tried for more than 24 hours. A replica that stops while it sends leaves the message to the others, so a message can arrive twice. A replica sends at most 2 messages of one tenant at a time, so a tenant with a slow server does not hold up the others. The same queue carries the [security notices](tokens.md#security-notices) about changes to accounts, which a tenant can switch off with `security_notices: off`. Queued messages of a user are dropped when the user is suspended or deleted. When the user gets a new email address, only the messages with a link are dropped, the [security notices](tokens.md#security-notices) stay. Failures are logged without the recipient and the content, and counted in `tugra_emails_total`.

- Every connection uses TLS: STARTTLS (the default) or implicit TLS (`security: tls`, usually port 465). The certificate of the server is verified. A server without STARTTLS is not used.
- Authentication is AUTH PLAIN. Leave `username` and `password` out for a relay without it.
- A server with a certificate of a private authority needs that authority in the trust store of the system, or in the file that `SSL_CERT_FILE` names.
- A tenant administrator can use public addresses only. A system administrator and the configuration file can use a server in a private network.
- A system administrator can limit the domains that tenant administrators may send from, with `allowed_sender_domains` in the system settings.

## Admin panel

The admin panel is served at `/admin/` by the same binary and port. It has the sign-in, the Users screens (users, their roles, sessions and second factor, and invitations), the Roles (with permissions) and Clients screens (settings, secrets and roles), and the Settings screens (tenant settings with the MFA policy, security notices and account page, the email server with a test message, and for a system administrator the tenants and signing key rotation), and the Audit log screen (filters, paging and the details of an event; it needs `tugra:audit:read`). A system administrator signs in at `/admin/`, and a tenant's user at `/admin/t/<tenant>` if they hold at least one `tugra:` permission. The release image contains it. A binary that was built without Node shows a page that says so, and logs `this binary holds no built admin panel`.

The session is a cookie named `__Host-tugra_panel` (`Secure`, `HttpOnly`, `SameSite=Strict`). It needs `TUGRA_PUBLIC_URL` to be the address that people open, and HTTPS: a browser keeps a `Secure` cookie only on HTTPS, or on `localhost`. If the public URL has a path prefix, the cookie is named `__Secure-tugra_panel` and is limited to that path. A session ends after 30 minutes without use and 8 hours after the sign-in; these times are fixed. Keep the proxy from removing the `Origin`, `Sec-Fetch-Site` and `Cookie` headers.

The Helm chart does not route `/admin` or `/api/v1/panel` unless `ingress.panel.enabled` is `true`, see the [chart README](../charts/tugra/README.md).

Set `TUGRA_PANEL_ENABLED=false` on every replica to turn it off, for an installation that uses only the API. `/admin/` then answers 404. The panel is the one page of Tugra that runs JavaScript, so its `Content-Security-Policy` differs from the built-in pages: it allows scripts, styles, images and requests from Tugra itself and nothing else, except `data:` for images, which shows the logo of a tenant. A reverse proxy must not add inline script or other hosts to it.

## Exposure

`/healthz`, `/readyz` and `/metrics` are served on the same port as the sign-in and token endpoints. There is no second listener. `/metrics` has no authentication, so **do not publish it to the internet**: block it in the reverse proxy and let only your monitoring reach it, on the internal network.

An example for nginx:

```nginx
server {
    listen 443 ssl;
    server_name id.example.com;

    # Not for the public. Prometheus scrapes the replicas directly.
    location = /metrics {
        return 404;
    }

    location / {
        proxy_pass http://tugra:8080;
        proxy_set_header Host $host;
        # Replaces anything the client sent. Use $proxy_add_x_forwarded_for to
        # keep a chain, when another trusted proxy stands in front of this one.
        proxy_set_header X-Forwarded-For $remote_addr;
        proxy_set_header X-Forwarded-Proto $scheme;
    }
}
```

The probes `/healthz` and `/readyz` show no data, so they may stay reachable.

Publish only the paths that clients use. Behind a proxy that routes by prefix, `/t` (sign-in, tokens, discovery), `/system` and, if you want them, `/api` and `/admin` are enough, and `/metrics` is not among them. The Helm chart does it that way. Test the rule against variants of the path, such as `//metrics`, `/Metrics` and `/metrics/`, because a proxy that normalizes paths differently from your rule can let one through. Inside a cluster, any pod can reach the port. The chart has an optional [`networkPolicy`](../charts/tugra/README.md#network-policy) that lets only your ingress controller (and Prometheus) connect.

### Headers for the proxy

Tugra sends `Content-Security-Policy`, `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy` and `Cache-Control: no-store` on its pages and the panel. It does not send `Strict-Transport-Security`, because only the proxy knows that a name is served over https for good. Add it there, for the host of `TUGRA_PUBLIC_URL`, once https works: `Strict-Transport-Security: max-age=31536000; includeSubDomains`. The cookies of Tugra are `Secure` and `__Host-` prefixed, so the damage of a missing header is small, but the header closes the first http request.

`Permissions-Policy` (all features off) and `Cross-Origin-Opener-Policy: same-origin` are for the pages and the panel. Tugra itself sends them from the release that closes [#263](https://github.com/tugrahq/tugra/issues/263). Until you run that release, add the two at the proxy for `/t` and `/admin`. Do not add `Cross-Origin-Resource-Policy: same-origin` or a `Cross-Origin-Embedder-Policy` to the discovery document and the key set under `/t/<tenant>/` (the `.well-known` paths and the JWKS): other origins read them on purpose. Add no header that Tugra sends already with another value, a proxy that appends gives the browser two.

## Client IP address

The sign-in pages, the token endpoint and the revocation endpoint use the IP address of the caller for rate limiting, and the sign-in pages also for the [audit log](audit.md). Tugra takes it from the connection. Behind a reverse proxy that is the address of the proxy, so every user would share one counter.

Set `TUGRA_TRUSTED_PROXIES` to the addresses of your reverse proxies: a comma separated list of CIDR ranges or single addresses, such as `10.0.0.0/8,2001:db8::1`. It is empty by default. Then, for a request from one of them, Tugra reads `X-Forwarded-For` from the right and uses the first address that is not a trusted proxy. Everything left of it was written by the client and is ignored. A request from any other address is never read for the header. A range that covers every address (`/0`) is refused.

Trust only what you run:

- Every address in the list can choose the client IP of any request. It can dodge the rate limit and write a false address into the audit log. Do not trust a whole network that other machines or tenants share.
- The proxy must set the header. A trusted proxy that does not set it makes every request look like it came from the proxy.
- Keep Tugra off the public network, so that only the proxy can reach it.

The sign-in page refuses a form that does not come from the origin of `TUGRA_PUBLIC_URL`. The reverse proxy must pass the `Sec-Fetch-Site` and `Origin` headers of the browser on, which is the default, and users must reach Tugra at the address in `TUGRA_PUBLIC_URL`.

Whether a cookie is `Secure`, and every link in redirects and emails, come from `TUGRA_PUBLIC_URL`. The request, the `Host` header and `X-Forwarded-Proto` are never used for them. Set `TUGRA_PUBLIC_URL` to the address that users see.

## Outgoing requests

Some settings that administrators make hold a URL that Tugra then calls: the logout address of a client, a provider, a directory server, a webhook. A URL can point at the network behind Tugra, so every such request goes through one guard (`internal/egress`). It resolves the host once, refuses the request if any address is loopback, private (RFC 1918, unique local), link-local (the cloud metadata services at `169.254.169.254` and `fd00:ec2::254` too), shared (`100.64.0.0/10`), multicast, unspecified or reserved, in any IPv4-mapped form, and connects to the address it checked. It allows `https` on port 443 only, no user info or fragment in the URL, no redirect, no proxy, at most 1 MiB and 5 seconds. A failure is told to the caller as a class only: `blocked_address`, `blocked_scheme`, `too_large`, `timeout`, `unreachable` or `bad_response`, never what the target answered.

If a provider or server of yours is on a private network, list it:

```bash
export TUGRA_OUTBOUND_ALLOWED_HOSTS="idp.corp.example,ldap.corp.example:636,10.20.0.0/16"
```

An entry is a host name (all its addresses are then allowed, on the allowed ports), `host:port` (that port is allowed too), an address, or a CIDR range (a range that covers every address is refused). Only the entries relax the rule. The setting is read from the environment only: no API, panel or tenant configuration can change it, so a tenant administrator cannot widen it. `TUGRA_OUTBOUND_ALLOW_LOOPBACK_HTTP=true` allows plain `http` to loopback addresses for tests and local development; it is off by default and logged as a warning at startup. [LDAP sign-in](ldap-sign-in.md) uses the same guard (ports 389 and 636 are allowed by default; other ports need `host:port`); `TUGRA_LDAP_ALLOW_PLAIN=true` lets a server be used over `ldap://` without StartTLS, for tests only.

## Metrics

`GET /metrics` serves the Prometheus text format. It has no authentication and shows no secrets or user data.

| Metric | Meaning |
|---|---|
| `tugra_http_requests_total{route,method,code}` | Requests. `route` is the pattern of the router, such as `POST /t/{tenant}/sign-in`, and `unmatched` for paths that do not exist, so the number of series stays small. A `method` that is not a standard one is `other`. |
| `tugra_http_request_duration_seconds{route}` | Histogram of the time to answer. |
| `tugra_audit_events_total{action,outcome}` | [Audit events](audit.md): sign-ins, sign-outs, authorization codes, token requests, changes, with `success`, `failure` or `denied`. A rise of `user.sign_in` failures or of `session.reuse_detect` is worth an alert. |
| `tugra_emails_total{outcome}` | [Queued emails](#email-smtp): `sent`, `retried` (an attempt failed), `failed` (given up) and `expired`. A rise of `retried` or `failed` means the SMTP server refuses or cannot be reached. |
| `tugra_sms_total{outcome}` | [Queued text messages](guides/sms.md#queue-and-retries): `sent`, `retried` (an attempt failed), `failed` (given up) and `expired`. A rise of `retried` or `failed` means the webhook refuses or cannot be reached. |
| `tugra_idp_request_duration_seconds{provider,endpoint}` | Histogram of the requests that Tugra sends to Google, Apple, Microsoft, GitHub and generic OpenID Connect providers when somebody signs in with them: `provider` is `google`, `apple`, `microsoft`, `github` or `oidc` (all generic providers together), `endpoint` is `token` (the code exchange), `jwks` (the public keys, rarely) or `api` (GitHub: the user and address calls). Slow or rising values mean the provider or the network to it is slow. |
| `tugra_social_sign_ins_total{provider,result}` | Counter of the sign-ins with Google, Apple, Microsoft, GitHub, generic OpenID Connect and SAML providers that ended: `provider` is `google`, `apple`, `microsoft`, `github`, `oidc` or `saml` (all providers of a type together), `result` is `success` or the reason it did not work: `state_invalid`, `binding_failed`, `provider_denied`, `provider_unavailable`, `token_invalid`, `email_missing`, `email_not_verified`, `sign_up_disabled`, `domain_not_allowed`, `user_not_usable`, `account_exists`, `account_privileged`, `issuer_changed`, `signature_invalid`, `response_invalid`, `assertion_invalid`, `assertion_replayed` (the last four are SAML only: a response that no certificate of the provider signed or that is not well formed, one that fails a check such as audience, destination, time or request id, and one that was used before), `mfa_failed`, `rate_limited` (refused by the rate limit, no audit event) or `other`. A rise of `provider_unavailable` is the provider or the network to it; of `binding_failed`, a browser that blocks the cookie of the sign-in, or somebody who tries to use a link of another browser. |
| `tugra_social_notifications_total{event,result}` | Counter of the [server-to-server notifications of Apple](social-login.md#apple-notifications): `event` is `consent-revoked`, `account-delete`, `email-disabled`, `email-enabled`, `unknown` or `none` (a request that was not a valid event), `result` is `handled`, `replayed`, `stale`, `invalid`, `rate_limited`, `provider_unavailable`, `error` or `other`. A rise of `invalid` is a wrong address or Services ID at Apple, or somebody who probes the address. `error` is a failure of Tugra: Apple retries it. |
| `tugra_social_native_sign_ins_total{provider,result}` | Counter of the [native sign-ins](social-login.md#native-apps-sign-in-with-an-id-token) (`POST /sign-in/social`) of a backend: `provider` is `google` or `apple`, `result` is `success`, `mfa_required`, `nonce_invalid`, `token_invalid`, `token_replayed`, `provider_unavailable`, `provider_disabled`, `email_missing`, `email_not_verified`, `sign_up_disabled`, `domain_not_allowed`, `user_not_usable`, `rate_limited` or `other`. A rise of `token_replayed` or `nonce_invalid` is an app or a backend that retries, or somebody who replays a stolen token. |
| `tugra_unusual_sign_ins_total{action}` | Counter of sign-ins that the [unusual sign-in](tokens.md#unusual-sign-ins) check flagged: `action` is `notify` or `step_up` (the tenant setting at that time). Zero while no tenant sets `suspicious_sign_in`. |
| `tugra_outbound_requests_total{purpose,class}` | [Outgoing requests](#outgoing-requests) to URLs that administrators supplied. `purpose` is `logout`, `oidc`, `saml`, `ldap`, `sms` or `other`; `class` is `ok` or `blocked_address`, `blocked_scheme`, `too_large`, `timeout`, `unreachable`, `bad_response`. A rise of `blocked_address` is a URL that points inside (a mistake, or an attempt), or a host that needs an entry in `TUGRA_OUTBOUND_ALLOWED_HOSTS`. |
| `tugra_scim_operations_total{resource,operation,result}` | [SCIM](guides/scim.md) requests that were answered: `resource` is `user`, `group` or `discovery`, `operation` is `list`, `get`, `create`, `replace`, `patch` or `delete`, `result` is `success`, `invalid`, `denied`, `not_found`, `conflict` or `error`. A rise of `denied` is a token that lacks a permission, or a user that the client may not change. |
| `tugra_scim_operations_total{resource,operation,result}` | [SCIM](guides/scim.md) requests that were answered: `resource` is `user` or `discovery`, `operation` is `list`, `get`, `create`, `replace`, `patch` or `delete`, `result` is `success`, `invalid`, `denied`, `not_found`, `conflict` or `error`. A rise of `denied` is a token that lacks a permission, or a user that the client may not change. |
| `tugra_backchannel_logouts_total{outcome}` | [Back-channel logout](tokens.md#back-channel-logout) tokens: `sent`, `retried` (an attempt failed and will be repeated), `failed` (given up: final answer, blocked address, no answer in 10 minutes), `expired`, `dropped` (the client or its address is gone, or the queue was over its limit). A rise of `failed` is an application that does not take the token, or a URL that needs an entry in `TUGRA_OUTBOUND_ALLOWED_HOSTS`. |
| `tugra_backchannel_logout_queue_depth` | Logout tokens that wait to be sent, over all tenants. It is `0` when the applications answer. A number that stays high means that one or more applications are slow or down; the queue holds 10000 per tenant and drops the oldest after that. |
| `tugra_saml_signing_cert_expiry_seconds` | Seconds until the earliest end of an active [SAML signing certificate](decisions.md#saml-identity-provider) of any tenant. It is negative once one has ended: the applications of that tenant cannot sign in. Tugra prepares the next key 90 days before; the series is left out while no tenant has a key. Alert below `2592000` (30 days). |
| `tugra_personal_access_token_uses_total{result}` | Requests with a [personal access token](guides/personal-access-tokens.md): `result` is `success`, `invalid`, `expired`, `disabled` or `rate_limited`. A steady rise of `invalid` is somebody guessing tokens, or a script with an old one. |
| `tugra_db_connections{state}` | Database connections: `in_use`, `idle`, `max`. |
| `tugra_db_acquires_total`, `tugra_db_acquires_waited_total` | Connections taken, and taken only after a wait. Many waits mean the pool is too small. |
| `tugra_encryption_values_pending` | Stored values that are not encrypted with `TUGRA_ENCRYPTION_KEY`. Above `0` only during a [key rotation](#rotating-the-encryption-key), or when a key is missing. Absent when the database does not answer. |
| `go_*`, `process_*` | The Go runtime and the process. |

Counters start at zero when a replica starts. They count what that replica did.

A Grafana dashboard and Prometheus alert rules for these metrics are in [examples/observability](../examples/observability); [Dashboard and alerts](observability.md) explains the panels and the alerts. The dashboard on grafana.com has the ID: to be added when it is published.
