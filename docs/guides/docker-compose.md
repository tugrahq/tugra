# Install Tugra with Docker Compose

This guide runs Tugra on one host with Docker Compose, for people who do not use Kubernetes. The example in [examples/compose](../../examples/compose) starts three containers:

- **Tugra**, from a pinned release image, with a read-only root filesystem, no capabilities and a memory limit. It publishes no port.
- **PostgreSQL 18** with a named volume and a health check. It sits on a network without a route to the outside and publishes no port.
- **Caddy**, the reverse proxy. It is the only container with published ports (80 and 443), gets the TLS certificate from Let's Encrypt, and does not pass `/metrics`, `/healthz` and `/readyz` on.

One host is one point of failure. For several replicas use the [Helm chart](../installation.md#kubernetes). Tested with Docker 29 and Compose 5.

## What you need

- A host with Docker and the Compose plugin (2.24 or newer), and `openssl`, `curl` and `jq`.
- A domain name that points to the host, and the ports 80 and 443 open from the internet. Caddy needs both to get the certificate.

## 1. Get the files

<!-- x-release-please-start-version -->
<!-- runnable: compose -->
```bash
git clone --depth 1 --branch v1.6.3 https://github.com/tugrahq/tugra.git
cp -r tugra/examples/compose tugra-compose
cd tugra-compose
```
<!-- x-release-please-end -->

Use the tag of the release you want: the image in `compose.yaml` has the same version. Run every command below in `tugra-compose`.

## 2. Make the secrets

The settings and secrets are in the file `.env`, which Compose reads and which you never commit. `.env.example` shows its keys without values. Make `.env` with random values, readable by you only. Tugra reads its secrets from environment variables, so there is no `*_FILE` variant to set up.

<!-- runnable: compose -->
```bash
umask 077
cat > .env <<EOF
TUGRA_DOMAIN=id.example.com
TUGRA_ENCRYPTION_KEY=$(openssl rand -base64 32)
POSTGRES_PASSWORD=$(openssl rand -hex 24)
TUGRA_ADMIN_EMAIL=admin@example.com
TUGRA_ADMIN_PASSWORD=$(openssl rand -hex 16)
PROVISIONER_SECRET=$(openssl rand -hex 32)
EOF
```

Replace `id.example.com` and the email address. Then:

- **Back up `.env`** to a place that is not this host, such as a password manager. Without `TUGRA_ENCRYPTION_KEY` the stored secrets (signing keys, SMTP passwords) cannot be read, and a database backup is of no use. Keep it apart from the database backups.
- `TUGRA_DOMAIN` becomes part of every token issuer, `https://<domain>/t/<tenant>`. Choose it once.
- The administrator password has at least 12 characters. It is used only when the administrator is created, on the first start.
- Whoever may run `docker inspect` on the host can read the environment of the containers. Give access to the Docker group only to people you trust.

## 3. Start

<!-- runnable: compose retry=45 expect='"https://[^"]+/system"' -->
```bash
docker compose up -d
docker compose ps
curl -s https://id.example.com/system/.well-known/openid-configuration | jq .issuer
```

On the first start Tugra waits for PostgreSQL, runs its migrations, creates the administrator, applies [tugra.yaml](../../examples/compose/tugra.yaml) and listens. Caddy gets the certificate within a few seconds. The last command prints `"https://id.example.com/system"`. If it does not, `docker compose logs tugra` and `docker compose logs caddy` say why. The usual reasons are a name that does not point to the host and a closed port 80 or 443.

## 4. Sign in as the first administrator, and create a tenant

The administrator of `TUGRA_ADMIN_EMAIL` exists from the first start, and later starts never change it. Sign in to the admin panel at `https://<domain>/admin/` with it (the [quick start](../../README.md#quick-start) walks through the panel). To check the sign-in without a browser, use the system realm with the client `provisioner` of `tugra.yaml`, which has the grant `direct_sign_in`:

<!-- runnable: compose expect='"authenticated"' -->
```bash
set -a; . ./.env; set +a
curl -s -u "provisioner:$PROVISIONER_SECRET" -H 'Content-Type: application/json' \
  -d "{\"login\":\"$TUGRA_ADMIN_EMAIL\",\"password\":\"$TUGRA_ADMIN_PASSWORD\",\"ip\":\"127.0.0.1\"}" \
  https://id.example.com/system/sign-in | jq .status
```

The answer is `"authenticated"`. For the management API, the same client asks for a token with `client_credentials` and the audience `tugra`. This creates the first tenant:

<!-- runnable: compose expect='"id": ?"acme"' -->
```bash
TOKEN=$(curl -s -u "provisioner:$PROVISIONER_SECRET" \
  -d grant_type=client_credentials -d audience=tugra \
  https://id.example.com/system/oauth/token | jq -r .access_token)

curl -s -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"id":"acme","name":"Acme"}' https://id.example.com/api/v1/tenants
```

The [installation guide](../installation.md#6-create-a-user) and the [management API](../management-api.md) go on from here. To keep tenants and clients in a file, put them in `tugra.yaml` and run `docker compose up -d` again, see [declarative configuration](../declarative-config.md).

The client `provisioner` is a key to everything. Remove it from `tugra.yaml` when you no longer need it, and `PROVISIONER_SECRET` with it, from `.env` and from `compose.yaml`.

## What the example sets

- **Ports.** Only Caddy publishes 80, 443 and 443/udp (HTTP/3). Tugra and PostgreSQL are reachable only inside the Compose networks.
- **TLS.** Caddy terminates it and renews the certificate. Keep the volume `caddy-data`: it holds the certificate and the account, and Let's Encrypt limits how many certificates a name gets.
- **`TUGRA_PUBLIC_URL`** is `https://<TUGRA_DOMAIN>`. Cookies, redirects and the issuer come from it, never from the request.
- **`TUGRA_TRUSTED_PROXIES`** is the subnet of the network `frontend` (`172.29.250.0/28`), where Caddy and Tugra are the only containers. Caddy sets `X-Forwarded-For` to the address of the caller, so the rate limit and the [audit log](../audit.md) see the client and not the proxy. If the subnet clashes with a network of the host, set `PROXY_SUBNET` in `.env`.
- **Not published.** The `Caddyfile` answers `404` for `/metrics`, `/healthz` and `/readyz`. To scrape metrics, join your Prometheus to the network of the project and read `http://tugra:8080/metrics`.
- **Security.** All three services have a read-only root filesystem, `cap_drop: [ALL]`, `no-new-privileges`, a process limit, memory and CPU limits and `restart: unless-stopped`. Tugra runs as user 65532, as in the [Helm chart](../installation.md#kubernetes). Caddy gets only `NET_BIND_SERVICE`. PostgreSQL gets five capabilities, because its entrypoint fixes the owner of the data directory and then drops to its own user.
- **Database connection.** It has no TLS, because the network `database` has no other member and no route to the outside. If you move PostgreSQL to another host, use `sslmode=verify-full` in `TUGRA_DATABASE_URL`.
- **Resources.** 256 MB for Tugra, 512 MB for PostgreSQL and 128 MB for Caddy. Raise PostgreSQL first when you have many users.

### Another reverse proxy

Any proxy that terminates TLS works. Remove the service `caddy` and the `Caddyfile`, publish your proxy as you do now, and let it reach `tugra:8080`: put it on the network `frontend`, or publish `127.0.0.1:8080:8080` on the service `tugra`. Then:

- Set `TUGRA_TRUSTED_PROXIES` to the address of the proxy, and let the proxy set `X-Forwarded-For` to the address it sees. See [Client IP address](../installation.md#client-ip-address).
- Do not publish `/metrics`. [Exposure](../installation.md#exposure) has an nginx example.
- Pass `Host`, `Origin` and `Sec-Fetch-Site` on unchanged.

## Backups

Back up the database with `pg_dump`, and `.env` as described above. [Backup, restore and a lost encryption key](backup-and-restore.md) says what is in a backup, what happens after a restore, and what to do without the key:

<!-- runnable: compose -->
```bash
mkdir -p backups
docker compose exec -T postgres pg_dump -U tugra -Fc tugra > "backups/tugra-$(date +%F).dump"
```

Run it from cron, copy the files off the host, and test a restore now and then. To restore into an empty installation (a new host, or after `docker compose down -v`), use the `.env` that belongs to the dump, then:

```bash
docker compose up -d postgres
docker compose exec -T postgres pg_restore -U tugra -d tugra --no-owner --no-privileges --single-transaction < backups/tugra-2026-12-22.dump
docker compose up -d
```

The first command creates the empty database `tugra`, the second fills it. If Tugra has already run on this installation, stop it and [empty the database](backup-and-restore.md#import-into-an-installed-instance) first. A dump taken during or after a [key rotation](#rotate-the-encryption-key) needs the keys of that time. With a key that does not fit the dump, Tugra stops at the start and says so, see [A key that does not fit](backup-and-restore.md#a-key-that-does-not-fit).

## Upgrade

Inside a major version the API, the claims and the configuration format do not break, but read the release notes first, and see [Versioning](../versioning.md#upgrading) for the versions you can upgrade from. Take a backup, change the tag in the `image:` line of `tugra` in `compose.yaml`, and run:

```bash
docker compose pull
docker compose up -d
docker compose logs --tail 20 tugra
```

Migrations run on start, and Tugra does not listen before they are done. Only the containers that changed are recreated. The restart takes a few seconds, in which requests fail: Caddy answers `502`.

PostgreSQL and Caddy are updated the same way with a newer tag. A new PostgreSQL major version needs a dump and a restore, not a tag change.

## Roll back

Migrations only add, so the release before the current one starts on the upgraded database:

1. Put the old tag back in `compose.yaml`.
2. Run `docker compose pull && docker compose up -d`.

This holds for one release. If the release notes say that a change cannot be undone, or you want to go back further, restore the dump that you took before the upgrade into an empty database instead, as in [Backups](#backups).

## Rotate the encryption key

[Rotating the encryption key](../installation.md#rotating-the-encryption-key) explains why the steps come in this order. Here, each step is a change of `.env` followed by `docker compose up -d tugra`:

1. Make a new key with `openssl rand -base64 32` and back it up. Keep the old one as `TUGRA_ENCRYPTION_KEY` and add `TUGRA_ENCRYPTION_DECRYPT_KEYS=<new>`.
2. Swap them: `TUGRA_ENCRYPTION_KEY=<new>` and `TUGRA_ENCRYPTION_DECRYPT_KEYS=<old>`.
3. Wait until `tugra_encryption_values_pending` is `0`, and at least one hour. Read it inside the network of the project: `docker compose exec caddy wget -qO- http://tugra:8080/metrics | grep encryption_values_pending`.
4. Remove `TUGRA_ENCRYPTION_DECRYPT_KEYS`.

Keep the old key as long as you keep dumps from before step 3.

## Stop and remove

`docker compose down` stops and removes the containers and keeps the volumes. `docker compose down -v` also deletes the database and the certificates: use it only to throw everything away.

## Test

[scripts/compose/test.sh](../../scripts/compose/test.sh) checks the example. CI runs it against the image built from the same commit, with the local certificate that Caddy makes for the name `localhost` in place of Let's Encrypt. It signs the administrator in, calls the management API through the proxy, and checks that the proxy does not publish `/metrics`, `/healthz` and `/readyz` and that only Caddy publishes a port.
