# Tugra Helm chart

Installs [Tugra](https://github.com/tugrahq/tugra) on Kubernetes. The chart does not run PostgreSQL: use a database that already exists, such as a CloudNativePG cluster behind PgBouncer. The chart never creates a Secret and never contains a secret value. It only names Secrets that you made, for example from Sealed Secrets.

## Install

Make the Secrets first. The names and keys below are the defaults:

```bash
kubectl create secret generic tugra-database --from-literal=database-url='postgres://tugra:...@pgbouncer:5432/tugra?sslmode=require'
kubectl create secret generic tugra-encryption --from-literal=encryption-key="$(openssl rand -base64 32)"
```

Back up the encryption key: without it the stored secrets cannot be read, and Tugra does not start on a database that holds them. [Backup, restore and a lost encryption key](../../docs/guides/backup-and-restore.md) says how to restore a database and what a lost key costs. Then install the chart of a release (the chart version is the Tugra version; `helm show chart oci://ghcr.io/tugrahq/charts/tugra --version <version>` shows it):

```bash
helm install tugra oci://ghcr.io/tugrahq/charts/tugra --version <version> \
  --set publicUrl=https://id.example.com \
  --set database.existingSecret=tugra-database \
  --set encryption.existingSecret=tugra-encryption
```

With Argo CD, use an `Application` with this chart as its source: [Install Tugra with Argo CD](../../docs/guides/argocd-install.md). To install from a clone of this repository, use `./charts/tugra` instead of the `oci://` address.

`publicUrl` is required. It becomes part of every token issuer, so choose it once.

## Versions

The chart version is the Tugra version, and the values follow [semantic versioning](../../docs/versioning.md#what-is-covered) from 1.0. To upgrade, change `--version`, and see [Upgrading](../../docs/versioning.md#upgrading) for the versions you can upgrade from and how to roll back (install the earlier chart `--version`).

## Values

[values.yaml](values.yaml) has every value with a comment, and [values.schema.json](values.schema.json) checks them: an unknown value, a missing required one or a wrong one stops `helm install`. The main ones:

| Value | Environment variable | Notes |
|---|---|---|
| `publicUrl` | `TUGRA_PUBLIC_URL` | Required. |
| `database.existingSecret`, `database.urlKey` | `TUGRA_DATABASE_URL` | Required. Key `database-url` by default. |
| `encryption.existingSecret`, `encryption.keyKey` | `TUGRA_ENCRYPTION_KEY` | Required. Key `encryption-key` by default. |
| `encryption.decryptKeysKey` | `TUGRA_ENCRYPTION_DECRYPT_KEYS` | Key in the same Secret, only while you rotate the key. |
| `trustedProxies` | `TUGRA_TRUSTED_PROXIES` | List of CIDR ranges or addresses. |
| `outboundAllowedHosts` | `TUGRA_OUTBOUND_ALLOWED_HOSTS` | List of host names, `host:port`, addresses or CIDR ranges on a private network that Tugra may call. Empty by default. |
| `outboundAllowLoopbackHttp` | `TUGRA_OUTBOUND_ALLOW_LOOPBACK_HTTP` | `false` by default. Plain `http` to loopback addresses, for tests and local development only. |
| `ldapAllowPlain` | `TUGRA_LDAP_ALLOW_PLAIN` | `false` by default. LDAP over `ldap://` without StartTLS, for tests and local development only. |
| `auditRetentionDays` | `TUGRA_AUDIT_RETENTION_DAYS` | 30 to 36500. |
| `panel.enabled` | `TUGRA_PANEL_ENABLED` | `true` by default. `false` turns the admin panel at `/admin/` off. |
| `admin.email` or `admin.username`, `admin.existingSecret`, `admin.passwordKey` | `TUGRA_ADMIN_*` | Initial administrator. The password is read from a Secret. |
| `config.inline` or `config.existingConfigMap` | `TUGRA_CONFIG` | The configuration file, mounted at `/etc/tugra/<config.key>`. |
| `extraEnv`, `extraEnvFrom`, `extraVolumes`, `extraVolumeMounts` | | Values for `${NAME}` and `${file:/path}` in the file, from Secrets. |

SMTP is not an environment variable: set it in the configuration file or through the management API.

## The configuration file

With `config.inline` the chart makes a ConfigMap and puts a checksum of it on the pods, so a change restarts them. With `config.existingConfigMap` the chart cannot see a change: run `kubectl rollout restart deploy/<name>`. Put no secret in the file. Write `${PROVISIONER_SECRET}` and give the variable with `extraEnv` from a Secret:

```yaml
config:
  inline: |
    version: 1
    system:
      clients:
        - id: provisioner
          secret: ${PROVISIONER_SECRET}
          grants: [client_credentials]
          management_api: true
extraEnv:
  - name: PROVISIONER_SECRET
    valueFrom:
      secretKeyRef: {name: tugra-clients, key: provisioner}
```

Check the file before you install or upgrade. `scripts/helm/config-check.sh` renders `config.inline` of a values file and runs `tugra config check` on it with the image, which has no shell: `scripts/helm/config-check.sh ghcr.io/tugrahq/tugra:<version> my-values.yaml`. The CI of this repository runs it on `ci/full.yaml`. The variables of `extraEnv` get a placeholder, because the check needs them present and not their value; see [Check the file](../../docs/declarative-config.md#check-the-file-before-you-deploy-it).

Helm would read `${...}` as plain text, so no escaping is needed. Do not give a secret with `--set` or in `extraEnv.value`: the value would be stored in the release.

## Replicas, probes and updates

- `replicaCount` is 2 by default. Replicas share the database. The first start of every replica waits for a database lock, so migrations and the file are applied by one replica at a time, and a rolling update is safe: migrations only add.
- Behind PgBouncer in transaction mode (the CloudNativePG pooler) the migration lock is a table lock with a lease, and it works after release 0.13.1. PgBouncer must be 1.21 or newer with `max_prepared_statements` above 0 (the default). See [Behind PgBouncer](../../docs/installation.md#behind-pgbouncer).
- `/healthz` is the liveness probe and `/readyz` (the database answers) the readiness probe. Tugra opens the database, migrates and applies the file before it listens, so a startup probe on `/healthz` allows up to `startupFailureThreshold * 5` seconds (five minutes by default) before liveness starts.
- The rolling update has `maxUnavailable: 0` and `maxSurge: 1`: the old pod stays until the new one is ready. A stopping pod lets running requests finish for 15 seconds.
- `podDisruptionBudget` allows one pod to be unavailable. A single replica with the budget on blocks a node drain: set `podDisruptionBudget.enabled=false` then.

## Resources

The defaults (`requests` 100m CPU and 128Mi, `limits` 256Mi memory, no CPU limit) hold on a node of any size. Tugra runs at most 4 password hashes at once, 19 MiB each, and sets the memory limit of the Go runtime to 80% of the container limit at start, so a burst of sign-ins peaked at about 220 MiB on 2, 4, 8 and 16 CPUs and was never killed (measured in [Sizing and benchmark](../../docs/sizing.md#footprint)). Without these two measures the 256Mi limit killed a pod that saw 16 CPUs. If you change `resources.limits.memory`, Tugra follows it; set `GOMEMLIMIT` with `extraEnv` only if you want another value. Do not set the memory limit below 256Mi. A CPU limit of 2 to 4 CPUs is good practice, and more than 4 CPUs per replica help little: add replicas instead.

## Exposure

`/metrics` has no authentication and shares the port of the sign-in endpoints. The Ingress of the chart routes only the prefixes `/t` (sign-in, tokens, discovery) and `/system`, plus `/api` with `ingress.exposeManagementApi=true`. `/metrics`, `/healthz` and `/readyz` are not published. The admin panel at `/admin/` is not routed either, because publishing a sign-in to the internet is the operator's decision: `ingress.exposePanel=true` routes `/admin` and, because the panel works through the management API, `/api` too. Use it only with `panel.enabled` and an https `publicUrl`: the session cookie is `Secure`. The panel's own protection is in [installation.md](../../docs/installation.md#admin-panel); put a rate limit or an allow list of addresses in the Ingress annotations if the panel must not be open to everyone. If you write your own Ingress, Gateway route or proxy, do the same. `serviceMonitor.enabled` scrapes the pods inside the cluster (needs the Prometheus Operator).

## Network policy

`networkPolicy.enabled=true` adds a `NetworkPolicy` for the pods. It is off by default, and it needs a network plugin that enforces policies. Ingress: only the peers in `networkPolicy.ingressFrom` reach the Tugra port. `/metrics`, `/healthz` and `/readyz` share that port, so list only the ingress controller and, for scraping, Prometheus. Egress: name resolution (port 53), PostgreSQL or PgBouncer at `networkPolicy.egress.postgresql.to` (port 5432, set `port` if yours differs), and SMTP on 25, 465 and 587. The mail server of a tenant is chosen by its administrator, so without `networkPolicy.egress.smtp.to` those ports are open to any destination; list your relay there if all tenants use it, or set `networkPolicy.egress.smtp.ports` to an empty list when no mail is sent. HTTPS to Google and Apple, for [sign-in with them](../../docs/social-login.md), is off: set `networkPolicy.egress.https.ports=[443]` to allow it (to any destination, or to the peers in `networkPolicy.egress.https.to`, for example your egress proxy). Nothing else leaves the pods. `ingressFrom` and `egress.postgresql.to` are required with `enabled`, because a policy without them would cut the pods off. A peer is a Kubernetes `NetworkPolicyPeer`:

```yaml
networkPolicy:
  enabled: true
  ingressFrom:
    - namespaceSelector:
        matchLabels: {kubernetes.io/metadata.name: ingress-nginx}
    - namespaceSelector:
        matchLabels: {kubernetes.io/metadata.name: monitoring}
  egress:
    postgresql:
      to:
        - podSelector:
            matchLabels: {cnpg.io/poolerName: tugra-rw}
```

If PostgreSQL is in another namespace, add a `namespaceSelector` next to the `podSelector` in the same entry.

## Metrics, dashboard and alerts

`serviceMonitor.enabled=true` scrapes `/metrics` of every pod. `prometheusRule.enabled=true` creates a `PrometheusRule` with the alert rules of Tugra (add the labels your Prometheus selects rules by in `prometheusRule.labels`). `grafana.dashboard.enabled=true` creates a ConfigMap with the dashboard and the label `grafana_dashboard: "1"`, which the dashboard sidecar of Grafana loads (`grafana.dashboard.labels` and `grafana.dashboard.annotations` change the label and add, for example, `grafana_folder`). All three are off by default, and the last two need nothing but the sidecar and the Operator. The rules and the dashboard are the files of [examples/observability](../../examples/observability); [Dashboard and alerts](../../docs/observability.md) says what they mean. The dashboard on grafana.com has the ID: to be added when it is published.

## Security

The pod runs as user 65532 with a read-only root filesystem, no privilege escalation, all capabilities dropped, the `RuntimeDefault` seccomp profile, and no token of the Kubernetes API. The image tag is the app version of the chart, never `latest`: set `image.tag` and `image.digest` to pin something else.

## Tests

```bash
scripts/helm/test.sh     # lint and template tests, needs only helm
scripts/helm/e2e.sh      # installs the chart in the cluster of the current kubectl context, see the script
```

`e2e.sh` deletes and creates a namespace and runs a PostgreSQL without a password: use a cluster made for the test, such as kind or k3d with its own `KUBECONFIG`. CI does this in the job `chart`.

## License

Apache-2.0, like the rest of the repository. See the [LICENSE](https://github.com/tugrahq/tugra/blob/main/LICENSE).
