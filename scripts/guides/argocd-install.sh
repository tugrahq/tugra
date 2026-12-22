#!/usr/bin/env bash
# Checks docs/guides/argocd-install.md: installs Argo CD from its official
# manifest, applies examples/argocd-install/application.yaml (the published
# chart, with only publicUrl changed), with a test PostgreSQL and Secrets made
# by kubectl, and waits for Synced and Healthy. Then the administrator signs in
# and a change by hand is put back by selfHeal. Every secret is made for this
# run and never written to a file.
#
# Only for a cluster that you made for this, such as k3d or kind with its own
# KUBECONFIG: it creates the namespaces argocd and tugra and deletes tugra.
#   KUBECONFIG=... scripts/guides/argocd-install.sh
set -euo pipefail

root=$(cd "$(dirname "$0")/../.." && pwd)
argocd_version=${ARGOCD_VERSION:-v3.6.7}
ns=tugra
pf=

context=$(kubectl config current-context)
case $context in
  k3d-* | kind-*) ;;
  *) echo "refusing to run in the context '$context': use a k3d or kind cluster of its own" >&2; exit 1 ;;
esac

cleanup() {
  status=$?
  if [[ $status != 0 ]]; then
    kubectl -n argocd get pods || true
    kubectl -n argocd get events --sort-by=.lastTimestamp | grep -v Normal | tail -20 || true
    kubectl -n argocd get application tugra -o yaml | sed -n '/^status:/,$p' | head -60 || true
    kubectl -n "$ns" get pods -o wide || true
    kubectl -n "$ns" logs -l app.kubernetes.io/name=tugra --tail=30 --all-containers --prefix || true
  fi
  if [[ -n "$pf" ]]; then kill "$pf" 2>/dev/null || true; fi
  kubectl -n argocd delete application tugra --ignore-not-found --wait=true --timeout=120s >/dev/null 2>&1 || true
  kubectl delete namespace "$ns" --ignore-not-found --wait=false >/dev/null 2>&1 || true
  exit $status
}
trap cleanup EXIT

kubectl create namespace argocd --dry-run=client -o yaml | kubectl apply -f - >/dev/null
kubectl apply -n argocd --server-side --force-conflicts \
  -f "https://raw.githubusercontent.com/argoproj/argo-cd/$argocd_version/manifests/install.yaml" >/dev/null
for d in argocd-server argocd-repo-server argocd-redis; do
  kubectl -n argocd rollout status deploy/$d --timeout=600s
done
kubectl -n argocd rollout status statefulset/argocd-application-controller --timeout=600s

kubectl delete namespace "$ns" --ignore-not-found --wait=true
kubectl create namespace "$ns"
kubectl -n "$ns" apply -f "$root/scripts/helm/postgres.yaml" >/dev/null
kubectl -n "$ns" rollout status deploy/postgres --timeout=600s

provisioner_secret=$(openssl rand -hex 32)
admin_password=$(openssl rand -hex 16)
kubectl -n "$ns" create secret generic tugra-database \
  --from-literal=database-url='postgres://postgres@postgres:5432/tugra?sslmode=disable'
kubectl -n "$ns" create secret generic tugra-encryption --from-literal=encryption-key="$(openssl rand -base64 32)"
kubectl -n "$ns" create secret generic tugra-admin --from-literal=admin-password="$admin_password"
kubectl -n "$ns" create secret generic tugra-clients --from-literal=provisioner="$provisioner_secret"

# Only the public URL differs from the example: a test reaches Tugra on localhost.
sed 's#https://id.example.com#http://localhost:8080#' "$root/examples/argocd-install/application.yaml" | kubectl apply -f -

for _ in $(seq 90); do
  state=$(kubectl -n argocd get application tugra -o jsonpath='{.status.sync.status} {.status.health.status}' 2>/dev/null || true)
  [[ "$state" == "Synced Healthy" ]] && break
  sleep 5
done
[[ "$state" == "Synced Healthy" ]] || { echo "application state: '$state', want 'Synced Healthy'" >&2; exit 1; }
ready=$(kubectl -n "$ns" get deploy tugra -o jsonpath='{.status.readyReplicas}')
[[ "$ready" == 2 ]] || { echo "ready replicas: $ready, want 2" >&2; exit 1; }

kubectl -n "$ns" port-forward svc/tugra 18186:8080 >/dev/null &
pf=$!
for _ in $(seq 30); do curl -sf localhost:18186/readyz >/dev/null && break; sleep 1; done
status=$(curl -sf -u "provisioner:$provisioner_secret" -H 'Content-Type: application/json' \
  -d "{\"login\":\"admin@example.com\",\"password\":\"$admin_password\",\"ip\":\"127.0.0.1\"}" \
  localhost:18186/system/sign-in | jq -r .status)
[[ "$status" == authenticated ]] || { echo "sign-in status: $status" >&2; exit 1; }
echo "signed in"

# selfHeal puts a change by hand back.
kubectl -n "$ns" scale deploy/tugra --replicas=1 >/dev/null
for _ in $(seq 30); do
  [[ "$(kubectl -n "$ns" get deploy tugra -o jsonpath='{.spec.replicas}')" == 2 ]] && break
  sleep 2
done
[[ "$(kubectl -n "$ns" get deploy tugra -o jsonpath='{.spec.replicas}')" == 2 ]] || { echo "selfHeal did not restore the replicas" >&2; exit 1; }
echo "argocd install check passed"
