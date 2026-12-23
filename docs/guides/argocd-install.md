# Install Tugra with Argo CD

This guide installs Tugra on Kubernetes with an Argo CD `Application` that uses the published Helm chart. It assumes that you already have Argo CD and a PostgreSQL database. It does not install either of them. (For signing in to Argo CD with Tugra, see [Single sign-on for Argo CD](argocd.md).)

You need:

- Argo CD 3 with access to the cluster that runs Tugra, and a way to put Secrets into that cluster (step 1).
- A PostgreSQL database and a user that owns it, reachable from the cluster, for example behind PgBouncer. See [Create a database](../installation.md#2-create-a-database).
- A DNS name for Tugra and an Ingress controller, if users sign in from outside the cluster.

Tested with Argo CD 3.6.7 and k3s 1.35 (k3d 5.9.0), with the chart 0.11.0.

## The rule for secrets

The Application is plain YAML in a Git repository, so it holds no secret. The chart does not either: it never creates a Secret, and every secret setting is the name of a Secret that already exists in the namespace of Tugra (`database.existingSecret`, `encryption.existingSecret`, `admin.existingSecret`, and `extraEnv` for the values of the configuration file). How the Secrets get there is your choice, and step 1 shows four ways. Never put a secret value in `valuesObject`: Argo CD shows it in its screens, and Git keeps it.

## 1. Make the Secrets

The example uses the namespace `tugra` and four Secrets. The names and keys are the defaults of the chart, except `tugra-clients`:

| Secret | Key | Value |
|---|---|---|
| `tugra-database` | `database-url` | PostgreSQL URL, for example `postgres://tugra:...@pgbouncer.db:5432/tugra?sslmode=require` |
| `tugra-encryption` | `encryption-key` | 32 random bytes in base64: `openssl rand -base64 32`. Back it up, see [Backup and restore](backup-and-restore.md). |
| `tugra-admin` | `admin-password` | Password of the first administrator, 12 characters or more |
| `tugra-clients` | `provisioner` | Secret of the client `provisioner` of the configuration file: `openssl rand -hex 32` |

Pick one way. All of them make the same four Secrets in the namespace `tugra`.

### A. kubectl

The simplest, and the way to try the guide. The Secrets live only in the cluster, so keep a copy of the encryption key somewhere else.

```bash
kubectl create namespace tugra
read -rs DATABASE_URL    # type or paste the URL, nothing is echoed
kubectl -n tugra create secret generic tugra-database --from-literal=database-url="$DATABASE_URL"
kubectl -n tugra create secret generic tugra-encryption --from-literal=encryption-key="$(openssl rand -base64 32)"
kubectl -n tugra create secret generic tugra-admin --from-literal=admin-password="$(openssl rand -hex 16)"
kubectl -n tugra create secret generic tugra-clients --from-literal=provisioner="$(openssl rand -hex 32)"
```

### B. Sealed Secrets

The encrypted `SealedSecret` is safe in Git, and the controller of [Sealed Secrets](https://github.com/bitnami-labs/sealed-secrets) makes the Secret in the cluster. A `SealedSecret` is bound to its name and namespace, so seal with `--namespace tugra`. Fetch the public certificate of the controller once (`kubeseal --fetch-cert`) or use the one that your operator gives you.

```bash
read -rs DATABASE_URL
kubectl create secret generic tugra-database --namespace tugra --dry-run=client -o yaml \
  --from-literal=database-url="$DATABASE_URL" |
  kubeseal --cert sealed-secrets-cert.pem --format yaml > tugra-database-sealed.yaml
# The same for tugra-encryption, tugra-admin and tugra-clients.
```

Commit the four `*-sealed.yaml` files to your GitOps repository, in a directory that another Argo CD Application syncs into the namespace `tugra` (with `CreateNamespace=true` as well). Keep the plain values, above all the encryption key, in your password manager: a `SealedSecret` cannot be read back without the private key of the controller.

### C. External Secrets Operator

Keep the values in a secret manager (Vault, AWS Secrets Manager and others) and let the [External Secrets Operator](https://external-secrets.io/) make the Secret. One `ExternalSecret` per Secret of the table, for example:

```yaml
apiVersion: external-secrets.io/v1
kind: ExternalSecret
metadata:
  name: tugra-encryption
  namespace: tugra
spec:
  secretStoreRef: {kind: ClusterSecretStore, name: my-store}
  target:
    name: tugra-encryption   # the name that the Application uses
  data:
    - secretKey: encryption-key
      remoteRef: {key: tugra/encryption-key}
```

### D. SOPS

Encrypt the Secret manifests with [SOPS](https://github.com/getsops/sops) and decrypt them in Argo CD, with a plugin such as KSOPS or a Helm secrets setup. Encrypt only the values (`sops --encrypt --encrypted-regex '^(data|stringData)$' ...`), and keep the key of SOPS (age or KMS) out of Git.

The examples B, C and D are the usual way of each tool. This guide ran only A.

## 2. Create the Application

[examples/argocd-install/application.yaml](../../examples/argocd-install/application.yaml) is the whole Application. Copy it into your GitOps repository, change `publicUrl` (and `admin.email`) and apply it, or let a parent Application or ApplicationSet apply it:

<!-- x-release-please-start-version -->
```yaml
spec:
  source:
    repoURL: ghcr.io/tugrahq/charts
    chart: tugra
    targetRevision: 0.14.0
```
<!-- x-release-please-end -->

```bash
kubectl apply -f application.yaml
```

What it says:

- `repoURL` and `chart` are the OCI chart `oci://ghcr.io/tugrahq/charts/tugra`. Write it without `oci://`. The registry is public, so Argo CD needs no credentials and no registered repository.
- `targetRevision` is the chart version, which equals the Tugra version, and the image tag follows it. Pin it. Do not use a range or `*`.
- `valuesObject` has the [values of the chart](../../charts/tugra/values.yaml) and, for secrets, only names. `publicUrl` is part of every token issuer: choose it once. To publish the sign-in endpoints, set `ingress` as in the comment of the example. The [chart README](../../charts/tugra/README.md) describes every value.
- `config.inline` is the [configuration file](../declarative-config.md). Prefer it to `config.existingConfigMap` with Argo CD: the chart puts a checksum of the file on the pods, so a change in Git restarts them. A restart by hand (`kubectl rollout restart`) is a change in the cluster that `selfHeal` reverts.
- `CreateNamespace=true` makes the namespace if the Secrets did not. `ServerSideApply=true` and `PruneLast=true` are the usual settings of Argo CD installs; the chart works without them. No `ignoreDifferences` is needed: the chart has no field that a controller changes.
- `finalizers` makes Argo CD delete Tugra when you delete the Application. The database is not touched. Remove the finalizer if you want the Deployment to stay.

## 3. Check it

Argo CD syncs by itself. The pods wait for the database and for the migrations, so the first sync may show `Progressing` for a minute.

```bash
kubectl -n argocd get application tugra     # SYNC STATUS Synced, HEALTH STATUS Healthy
kubectl -n tugra get pods                   # two pods, READY 1/1
```

If a pod shows `CreateContainerConfigError`, a Secret or a key of it is missing: `kubectl -n tugra describe pod` names it. If a pod restarts and `kubectl -n tugra logs deploy/tugra` says `database not reachable yet`, the database URL is wrong or the database cannot be reached from the cluster.

Then sign in as the first administrator, through the client `provisioner`. Use the public address, or `kubectl -n tugra port-forward svc/tugra 8080:8080` for a check from your machine (with `publicUrl: http://localhost:8080`):

```bash
PROVISIONER_SECRET=$(kubectl -n tugra get secret tugra-clients -o jsonpath='{.data.provisioner}' | base64 -d)
ADMIN_PASSWORD=$(kubectl -n tugra get secret tugra-admin -o jsonpath='{.data.admin-password}' | base64 -d)
curl -s -u "provisioner:$PROVISIONER_SECRET" -H 'Content-Type: application/json' \
  -d "{\"login\":\"admin@example.com\",\"password\":\"$ADMIN_PASSWORD\",\"ip\":\"127.0.0.1\"}" \
  https://id.example.com/system/sign-in | jq .status
```

The answer is `"authenticated"`. The next steps (a tenant, users, clients, the admin panel at `/admin/`) are the same as for every installation, see [Installation](../installation.md).

## Upgrade

Change `targetRevision` to the new version in Git and merge. Argo CD pulls the new chart (the chart version is the app version, and the image tag follows it), and the Deployment does a rolling update (`maxUnavailable: 0`), so the old pods serve until the new ones are ready. Read [Upgrading](../versioning.md#upgrading) first: it lists the versions you can upgrade from. Back up the database before an upgrade, see [Backup and restore](backup-and-restore.md).

To go back, set the earlier version again in Git. This works one release back, see [Rolling back](../versioning.md#rolling-back) for what to know first. Do not use the Rollback button of Argo CD: it does not work while automated sync is on, and Git would still say the new version.

## Sync policy, replicas and migrations

- **`selfHeal`** puts every change that is not in Git back, such as `kubectl scale`. Set the number of replicas with `replicaCount` in `valuesObject`. This guide scaled the Deployment to one pod by hand, and Argo CD set it back to two within seconds.
- **`prune`** deletes what the chart no longer renders, for example the Ingress after `ingress.enabled: false`. It never deletes the Secrets that you made, because Argo CD does not own them, unless they are in an Application that prunes them. The Secrets of step 1 B to D belong to their own Application: take care when you delete it.
- **Several replicas** start at once and take turns: the migrations and the configuration file are applied under locks in the database (the table `goose_lock` for the migrations, an advisory lock for the file), and a replica does not listen before it has finished. A sync with two or more replicas is therefore safe, and the startup probe gives the first start up to five minutes (`startupFailureThreshold`). With `podDisruptionBudget.enabled` and a single replica, a node drain waits: use two replicas, or turn the budget off.

## Check this guide

[scripts/guides/argocd-install.sh](../../scripts/guides/argocd-install.sh) runs the steps with Argo CD 3.6.7 in a cluster that you made for it, with a test PostgreSQL and Secrets made by `kubectl`, and signs the administrator in. CI checks the example on every change: [scripts/helm/test.sh](../../scripts/helm/test.sh) reads `examples/argocd-install/application.yaml`, checks that it names the published chart at the version of this commit, that `valuesObject` passes the schema and renders, and that it holds no Secret and no secret value.
