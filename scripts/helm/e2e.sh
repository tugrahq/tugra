#!/usr/bin/env bash
# Installs the chart in the cluster of the current kubectl context, with a
# throwaway PostgreSQL, and signs a user in. Only for a test cluster that you
# made for this: it creates and deletes the namespace $NAMESPACE.
#
#   IMAGE_REPOSITORY=tugra IMAGE_TAG=ci scripts/helm/e2e.sh
#
# The image must be loaded into the cluster already (kind load, k3d image import).
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
ns=${NAMESPACE:-tugra-e2e}
repository=${IMAGE_REPOSITORY:-tugra}
tag=${IMAGE_TAG:-ci}
release=tugra
pf=
values=$(mktemp)

cleanup() {
  status=$?
  if [[ $status != 0 ]]; then
    kubectl -n "$ns" get pods -o wide || true
    kubectl -n "$ns" logs -l app.kubernetes.io/name=tugra --tail=50 --all-containers --prefix || true
    kubectl -n "$ns" describe pods -l app.kubernetes.io/name=tugra | tail -40 || true
  fi
  rm -f "$values"
  if [[ -n "$pf" ]]; then kill "$pf" 2>/dev/null || true; fi
  helm -n "$ns" uninstall "$release" >/dev/null 2>&1 || true
  kubectl delete namespace "$ns" --wait=false >/dev/null 2>&1 || true
  exit $status
}
trap cleanup EXIT

kubectl delete namespace "$ns" --ignore-not-found --wait=true
kubectl create namespace "$ns"
kubectl -n "$ns" apply -f "$root/scripts/helm/postgres.yaml"
kubectl -n "$ns" rollout status deploy/postgres --timeout=180s

# Random values made here, never written to a file.
provisioner_secret=$(openssl rand -hex 32)
backend_secret=$(openssl rand -hex 32)
user_password=$(openssl rand -hex 16)
kubectl -n "$ns" create secret generic tugra-database \
  --from-literal=database-url='postgres://postgres@postgres:5432/tugra?sslmode=disable'
kubectl -n "$ns" create secret generic tugra-encryption \
  --from-literal=encryption-key="$(openssl rand -base64 32)"
kubectl -n "$ns" create secret generic tugra-clients \
  --from-literal=provisioner="$provisioner_secret" --from-literal=backend="$backend_secret"

cat >"$values" <<YAML
image:
  repository: $repository
  tag: "$tag"
  pullPolicy: Never
publicUrl: http://localhost:8080
database:
  existingSecret: tugra-database
encryption:
  existingSecret: tugra-encryption
config:
  inline: |
    version: 1
    system:
      clients:
        - id: provisioner
          secret: \${PROVISIONER_SECRET}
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
            secret: \${BACKEND_SECRET}
            grants: [direct_sign_in]
extraEnv:
  - name: PROVISIONER_SECRET
    valueFrom:
      secretKeyRef: {name: tugra-clients, key: provisioner}
  - name: BACKEND_SECRET
    valueFrom:
      secretKeyRef: {name: tugra-clients, key: backend}
YAML

# Both replicas start at once and take turns for the migrations.
helm -n "$ns" install "$release" "$root/charts/tugra" -f "$values" --wait --timeout 5m
kubectl -n "$ns" rollout status deploy/"$release" --timeout=120s
ready=$(kubectl -n "$ns" get deploy "$release" -o jsonpath='{.status.readyReplicas}')
[[ "$ready" == 2 ]] || { echo "ready replicas: $ready, want 2" >&2; exit 1; }
kubectl -n "$ns" get pdb "$release"

kubectl -n "$ns" port-forward "svc/$release" 18080:8080 >/dev/null &
pf=$!
for _ in $(seq 30); do curl -sf localhost:18080/readyz >/dev/null && break; sleep 1; done
curl -sf localhost:18080/readyz
echo
# The image holds the built panel, not the notice of a build without it.
curl -sf localhost:18080/admin/ | grep -q 'id="root"'

token=$(curl -sf -u "provisioner:$provisioner_secret" -d grant_type=client_credentials -d audience=tugra \
  localhost:18080/system/oauth/token | jq -r .access_token)
curl -sf -H "Authorization: Bearer $token" -H 'Content-Type: application/json' \
  -d "{\"email\":\"ada@acme.com\",\"name\":\"Ada\",\"password\":\"$user_password\"}" \
  localhost:18080/api/v1/tenants/acme/users >/dev/null
status=$(curl -sf -u "backend:$backend_secret" -H 'Content-Type: application/json' \
  -d "{\"login\":\"ada@acme.com\",\"password\":\"$user_password\",\"ip\":\"127.0.0.1\"}" \
  localhost:18080/t/acme/sign-in | jq -r .status)
[[ "$status" == authenticated ]] || { echo "sign-in status: $status" >&2; exit 1; }
echo "signed in"

# A rolling update must finish with every replica ready and the same data.
helm -n "$ns" upgrade "$release" "$root/charts/tugra" -f "$values" --set podAnnotations.rollout=two --wait --timeout 5m
kubectl -n "$ns" rollout status deploy/"$release" --timeout=120s
kill "$pf" 2>/dev/null || true
kubectl -n "$ns" port-forward "svc/$release" 18080:8080 >/dev/null &
pf=$!
for _ in $(seq 30); do curl -sf localhost:18080/readyz >/dev/null && break; sleep 1; done
status=$(curl -sf -u "backend:$backend_secret" -H 'Content-Type: application/json' \
  -d "{\"login\":\"ada@acme.com\",\"password\":\"$user_password\",\"ip\":\"127.0.0.1\"}" \
  localhost:18080/t/acme/sign-in | jq -r .status)
[[ "$status" == authenticated ]] || { echo "sign-in after the update: $status" >&2; exit 1; }
echo "chart e2e passed"
