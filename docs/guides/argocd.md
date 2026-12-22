# Single sign-on for Argo CD

Argo CD signs users in through Tugra with its own OpenID Connect support (`oidc.config`), without Dex. A user's Tugra roles become the groups of Argo CD's access rules.

The first part runs both on your machine, with Argo CD in a throwaway [k3d](https://k3d.io/) cluster. The second part lists the settings for your own installation. Tested with Argo CD 3.6.7 and k3d 5.9.0, by `scripts/guides/argocd.sh`, which follows the steps below and checks the sign-in and the access rights of each role.

## Try it on your machine

You need Linux with Docker and Compose, `k3d`, `kubectl`, `curl`, `jq`, `openssl`, a browser and the free ports 8081, 8085 and 8443 (the last one at the address of the k3d network only). The pods reach Tugra at the address of the k3d network on your machine, which Docker Desktop on macOS and Windows does not offer.

Run every command in one shell, from the root of a checkout of this repository. The cluster gets its own kubeconfig file, so your clusters and `~/.kube/config` are not touched.

On a machine that already runs clusters or many containers, check `cat /proc/sys/fs/inotify/max_user_instances` first. With the common default of 128, the pods of the new cluster may not start, see [When it does not work](#when-it-does-not-work).

### 1. Create a cluster and install Argo CD

```bash
export WORK="$(mktemp -d)"
export KUBECONFIG="$WORK/kubeconfig"
k3d cluster create tugra-argocd --no-lb --wait --timeout 240s \
  --kubeconfig-update-default=false --kubeconfig-switch-context=false
k3d kubeconfig get tugra-argocd > "$KUBECONFIG"

kubectl create namespace argocd
kubectl apply -n argocd --server-side --force-conflicts \
  -f https://raw.githubusercontent.com/argoproj/argo-cd/v3.6.7/manifests/install.yaml
for d in argocd-server argocd-repo-server argocd-redis; do
  kubectl -n argocd rollout status deployment/$d --timeout=600s
done
```

The first rollout takes a few minutes, because the cluster pulls the images of Argo CD. Wait for all three: the sign-in needs `argocd-redis`, and without it the browser waits at the callback until it fails.

### 2. Start Tugra with TLS

Tugra runs next to the cluster. Its address is the gateway of the k3d network, with a certificate made for this test.

```bash
export TUGRA_HOST="$(docker network inspect k3d-tugra-argocd -f '{{range .IPAM.Config}}{{println .Gateway}}{{end}}' | grep -m1 '\.')"
export TUGRA_URL="https://$TUGRA_HOST:8443"
export CERT_DIR="$WORK/certs" && mkdir "$CERT_DIR"
openssl req -x509 -newkey rsa:2048 -nodes -days 7 -subj /CN=tugra-local \
  -addext "subjectAltName=IP:$TUGRA_HOST" -keyout "$CERT_DIR/tls.key" -out "$CERT_DIR/tls.crt"

export TUGRA_ENCRYPTION_KEY="$(openssl rand -base64 32)"
export PROVISIONER_SECRET="$(openssl rand -hex 32)"
export ARGOCD_CLIENT_SECRET="$(openssl rand -hex 32)"

docker compose -f examples/argocd/compose.yaml up -d --build
until curl -sf --cacert "$CERT_DIR/tls.crt" "$TUGRA_URL/readyz" >/dev/null; do sleep 2; done
```

The files are [compose.yaml](../../examples/argocd/compose.yaml), [tls.conf](../../examples/argocd/tls.conf) and [tugra.yaml](../../examples/argocd/tugra.yaml).

### 3. Point Argo CD at Tugra

The client secret goes into `argocd-secret`, the settings into two ConfigMaps: [argocd-cm.yaml](../../examples/argocd/argocd-cm.yaml) and [argocd-rbac-cm.yaml](../../examples/argocd/argocd-rbac-cm.yaml).

```bash
kubectl -n argocd patch secret argocd-secret \
  -p "{\"stringData\":{\"oidc.tugra.clientSecret\":\"$ARGOCD_CLIENT_SECRET\"}}"

awk -v url="$TUGRA_URL" -v ca="$CERT_DIR/tls.crt" '
  /^ *TUGRA_CA$/ { while ((getline line < ca) > 0) print "      " line; next }
  { gsub(/TUGRA_URL/, url); gsub(/ARGOCD_URL/, "https://localhost:8081"); print }
' examples/argocd/argocd-cm.yaml > "$WORK/argocd-cm.yaml"
kubectl -n argocd patch configmap argocd-cm --type merge --patch-file "$WORK/argocd-cm.yaml"
kubectl -n argocd patch configmap argocd-rbac-cm --type merge --patch-file examples/argocd/argocd-rbac-cm.yaml

kubectl -n argocd rollout restart deployment/argocd-server
kubectl -n argocd rollout status deployment/argocd-server --timeout=300s
kubectl -n argocd port-forward svc/argocd-server 8081:443 >"$WORK/port-forward.log" 2>&1 &
```

### 4. Create a user

```bash
TOKEN=$(curl -s --cacert "$CERT_DIR/tls.crt" -u "provisioner:$PROVISIONER_SECRET" \
  -d grant_type=client_credentials -d audience=tugra \
  "$TUGRA_URL/system/oauth/token" | jq -r .access_token)

export ADA_PASSWORD="$(openssl rand -base64 18)"
USER_ID=$(curl -s --cacert "$CERT_DIR/tls.crt" -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d "{\"username\":\"ada\",\"email\":\"ada@example.com\",\"name\":\"Ada\",\"password\":\"$ADA_PASSWORD\"}" \
  "$TUGRA_URL/api/v1/tenants/acme/users" | jq -r .id)

curl -s --cacert "$CERT_DIR/tls.crt" -X PUT -H "Authorization: Bearer $TOKEN" \
  "$TUGRA_URL/api/v1/tenants/acme/users/$USER_ID/roles/argocd-admin"

echo "$ADA_PASSWORD"
```

### 5. Sign in

Open <https://localhost:8081> and accept the certificate warning. Choose **Log in via Tugra**, accept the warning for Tugra's certificate, and enter `ada` and the password of the last command. **User Info** in the menu shows the group `argocd-admin`, which may do everything. A user with the role `argocd-readonly` may only look, and a user with neither sees nothing.

**Log out** ends the session in Argo CD and in Tugra: the next sign-in asks for the password again.

With the `argocd` CLI, the same sign-in from a terminal:

```bash
SSL_CERT_FILE="$CERT_DIR/tls.crt" argocd login localhost:8081 --sso --insecure --config "$WORK/argocd-config"
argocd account get-user-info --config "$WORK/argocd-config"
```

### 6. Remove it

```bash
kill %1
docker compose -f examples/argocd/compose.yaml down -v
k3d cluster delete tugra-argocd
rm -rf "$WORK"
unset KUBECONFIG
```

## Your own installation

Use `https` for both, with certificates that are trusted. Below, Tugra is `https://id.example.com` with the tenant `acme`, and Argo CD is `https://argocd.example.com`.

### The clients in Tugra

In the [configuration file](../declarative-config.md), or with the [management API](../management-api.md):

```yaml
      - id: argocd                 # the web interface
        name: Argo CD
        secret: ${ARGOCD_CLIENT_SECRET}
        grants: [authorization_code, refresh_token]
        redirect_uris: [https://argocd.example.com/auth/callback]
        post_logout_redirect_uris: [https://argocd.example.com]
        scopes: [openid, profile, email, offline_access]
      - id: argocd-cli             # only for argocd login --sso
        name: Argo CD CLI
        public: true
        grants: [authorization_code, refresh_token]
        redirect_uris: [http://localhost:8085/auth/callback]
        scopes: [openid, profile, email, offline_access]
```

The CLI is a public client: it has no secret and uses PKCE. `8085` is the default port of `argocd login --sso`; a loopback redirect URI matches any port. Leave the client and `cliClientID` out if nobody uses the CLI.

Create the roles `argocd-admin` and `argocd-readonly` in the tenant and assign them to users.

### Argo CD

In the ConfigMap `argocd-cm`:

```yaml
data:
  url: https://argocd.example.com
  oidc.config: |
    name: Tugra
    issuer: https://id.example.com/t/acme
    clientID: argocd
    clientSecret: $oidc.tugra.clientSecret
    cliClientID: argocd-cli
    requestedScopes: [openid, profile, email]
    logoutURL: https://id.example.com/t/acme/logout?id_token_hint={{token}}&post_logout_redirect_uri={{logoutRedirectURL}}
```

Put the client secret into the Secret `argocd-secret` under the key `oidc.tugra.clientSecret`, through the way you manage secrets (a Sealed Secret, for example). If Tugra's certificate comes from your own authority, add it as `rootCA` to `oidc.config`.

`url` plus `/auth/callback` is the redirect URI, and `url` the address after a sign-out. Both have to match the client exactly.

### Roles

In the ConfigMap `argocd-rbac-cm`:

```yaml
data:
  scopes: "[roles]"
  policy.default: ""
  policy.csv: |
    g, argocd-admin, role:admin
    g, argocd-readonly, role:readonly
```

`scopes` names the claim of the ID token that Argo CD reads as groups. Tugra puts the roles of the user into `roles` for the scope `profile`.

### Logout

`logoutURL` sends the browser to the [end session endpoint](../tokens.md#end-session-endpoint) of Tugra with the ID token as `id_token_hint`, so Tugra ends the single sign-on session without a question and sends the browser back.

### How long a sign-in lasts

Argo CD uses the ID token as its session, and Tugra's lives for 10 minutes.

- In the web interface, the next page load after that signs in again, without a password as long as the single sign-on session lives (8 hours idle, 24 hours at most by default).
- The CLI refreshes the token with its refresh token. That needs the `refresh_token` grant and `offline_access` on `argocd-cli`, and a release of Tugra after 0.7.1.

A sign-out or an ended session reaches Argo CD when the ID token expires, at most 10 minutes later.

## When it does not work

- **The rollout in step 1 times out,** pods stay in `CreateContainerConfigError` or `Init:CrashLoopBackOff`, and their logs say `too many open files`: the machine has run out of inotify instances. Stop other clusters, or raise the limit as the [known issues of kind](https://kind.sigs.k8s.io/docs/user/known-issues/#pod-errors-due-to-too-many-open-files) describe, which apply to k3d too (`sudo sysctl fs.inotify.max_user_instances=512`, until the next reboot). Then run `kubectl -n argocd delete pod --all` and the `rollout status` commands of step 1 again.
- **The sign-in hangs after the password,** and the log of `argocd-server` says `lookup argocd-redis: i/o timeout` or `connection refused`: `argocd-redis` is not ready yet, usually because its image is still being pulled. `kubectl -n argocd get pods` shows it. Wait until it is `Running` and sign in again.
- **`no id_token in token response`** from the CLI: Tugra is 0.7.1 or older. Run `argocd relogin`.
- **`invalid_scope` or an error page at the sign-in:** the client in Tugra has to allow every scope that Argo CD asks for, `offline_access` included.
