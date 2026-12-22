#!/usr/bin/env bash
# Checks docs/guides/argocd.md: makes a k3d cluster of its own (own name, own
# kubeconfig in a temporary directory, ~/.kube/config is not touched), installs
# Argo CD from its official manifest at a pinned version, starts Tugra with TLS
# next to the cluster (examples/argocd), applies the ConfigMaps of the guide, and
# signs users in through Tugra with a scripted browser and with the argocd CLI.
# It checks the groups and what each group may do in Argo CD, and the sign-out.
# Every secret is made for this run.
#
# Needs Docker with compose, k3d, kubectl, openssl, python3 and the free ports
# 8081 (Argo CD, on localhost), 8085 (the CLI) and 8443 (Tugra, at the address
# of the k3d network). Takes 3 to 6 minutes, most of it for the images of Argo CD.
# KEEP=1 leaves the cluster and the containers up. TUGRA_IMAGE checks an image.
set -euo pipefail

root=$(cd "$(dirname "$0")/../.." && pwd)
argocd_version=${ARGOCD_VERSION:-v3.6.7}
cluster=${CLUSTER_NAME:-tugra-guides-argocd}
project=tugra-guides-argocd-check

WORK=$(mktemp -d)
export WORK KUBECONFIG="$WORK/kubeconfig"
pf=

# Every variable that compose.yaml needs, so that `compose down` works at any point.
export TUGRA_HOST=unset CERT_DIR="$WORK/certs" TUGRA_URL=
mkdir "$CERT_DIR"
export TUGRA_ENCRYPTION_KEY PROVISIONER_SECRET ARGOCD_CLIENT_SECRET
TUGRA_ENCRYPTION_KEY=$(openssl rand -base64 32)
PROVISIONER_SECRET=$(openssl rand -hex 32)
ARGOCD_CLIENT_SECRET=$(openssl rand -hex 32)

compose() { docker compose -p "$project" -f "$root/examples/argocd/compose.yaml" "$@"; }

cleanup() {
  status=$?
  if [[ $status -ne 0 ]]; then
    kubectl -n argocd get pods 2>/dev/null || true
    # Why a pod does not start (an image that cannot be pulled says so here, and nowhere else).
    kubectl -n argocd get events --sort-by=.lastTimestamp 2>/dev/null | grep -v Normal | tail -20 || true
    kubectl -n argocd logs deploy/argocd-server --tail=40 2>/dev/null || true
    compose logs --tail 40 tugra 2>/dev/null || true
    cat "$WORK/port-forward.log" 2>/dev/null || true
  fi
  if [[ -z "${KEEP:-}" ]]; then
    if [[ -n "$pf" ]]; then kill "$pf" 2>/dev/null || true; fi
    compose down -v --remove-orphans >/dev/null 2>&1 || true
    k3d cluster delete "$cluster" >/dev/null 2>&1 || true
    rm -rf "$WORK"
  else
    echo "left up: cluster $cluster, kubeconfig $KUBECONFIG, compose project $project"
  fi
  exit $status
}
trap cleanup EXIT

# 1. A cluster and Argo CD
k3d cluster create "$cluster" --no-lb --wait --timeout 240s \
  --kubeconfig-update-default=false --kubeconfig-switch-context=false >/dev/null
k3d kubeconfig get "$cluster" >"$KUBECONFIG"

kubectl create namespace argocd
kubectl apply -n argocd --server-side --force-conflicts \
  -f "https://raw.githubusercontent.com/argoproj/argo-cd/$argocd_version/manifests/install.yaml" >/dev/null
for d in argocd-server argocd-repo-server argocd-redis; do
  kubectl -n argocd rollout status deployment/$d --timeout=600s
done

# 2. Tugra with TLS, at the gateway of the network of the cluster
TUGRA_HOST=$(docker network inspect "k3d-$cluster" -f '{{range .IPAM.Config}}{{println .Gateway}}{{end}}' | grep -m1 '\.')
export TUGRA_HOST TUGRA_URL="https://$TUGRA_HOST:8443"
openssl req -x509 -newkey rsa:2048 -nodes -days 7 -subj /CN=tugra-local \
  -addext "subjectAltName=IP:$TUGRA_HOST" -keyout "$CERT_DIR/tls.key" -out "$CERT_DIR/tls.crt" 2>/dev/null

build=--build
if [[ -n "${TUGRA_IMAGE:-}" ]]; then build=--no-build; fi
compose up -d "$build" --quiet-pull
until curl -sf --cacert "$CERT_DIR/tls.crt" "$TUGRA_URL/readyz" >/dev/null; do sleep 2; done

# 3. Point Argo CD at Tugra (the commands of the guide)
kubectl -n argocd patch secret argocd-secret \
  -p "{\"stringData\":{\"oidc.tugra.clientSecret\":\"$ARGOCD_CLIENT_SECRET\"}}"

awk -v url="$TUGRA_URL" -v ca="$CERT_DIR/tls.crt" '
  /^ *TUGRA_CA$/ { while ((getline line < ca) > 0) print "      " line; next }
  { gsub(/TUGRA_URL/, url); gsub(/ARGOCD_URL/, "https://localhost:8081"); print }
' "$root/examples/argocd/argocd-cm.yaml" >"$WORK/argocd-cm.yaml"
kubectl -n argocd patch configmap argocd-cm --type merge --patch-file "$WORK/argocd-cm.yaml"
kubectl -n argocd patch configmap argocd-rbac-cm --type merge --patch-file "$root/examples/argocd/argocd-rbac-cm.yaml"

kubectl -n argocd rollout restart deployment/argocd-server
kubectl -n argocd rollout status deployment/argocd-server --timeout=300s
kubectl -n argocd port-forward svc/argocd-server 8081:443 >"$WORK/port-forward.log" 2>&1 &
pf=$!
until curl -sfk https://localhost:8081/healthz >/dev/null; do sleep 1; done

# The CLI of the same version, from the image of the server.
kubectl -n argocd exec deploy/argocd-server -- cat /usr/local/bin/argocd >"$WORK/argocd"
chmod +x "$WORK/argocd"

# 4 and 5. Users, sign-in, groups, sign-out
ARGOCD_BIN="$WORK/argocd" SSL_CERT_FILE="$CERT_DIR/tls.crt" python3 "$root/scripts/guides/argocd.py"
echo "argocd guide check passed"
