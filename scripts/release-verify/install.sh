#!/usr/bin/env bash
# Installs a published release the way a user does: the Helm chart from
# oci://ghcr.io/tugrahq/charts/tugra and the image from ghcr.io/tugrahq/tugra,
# in the cluster of the current kubectl context, with a throwaway PostgreSQL.
# Then it signs in through the panel and through a plain OpenID Connect client
# in a browser (web/e2e-release), and runs `helm test` if the chart has tests.
# Only for a cluster that you made for this (k3d or kind, with a KUBECONFIG of
# its own): it creates and deletes the namespace $NAMESPACE.
#
#   IMAGE_DIGEST=sha256:... scripts/release-verify/install.sh v0.12.1
#
# The browser needs `npm ci --ignore-scripts` in web/ and
# `./node_modules/.bin/playwright install chromium-headless-shell` first.
# Every secret is made for the run and never written to a file.
set -euo pipefail

tag=${1:?the release tag, such as v0.12.1}
version=${tag#v}
digest=${IMAGE_DIGEST:?the digest that resolve.sh printed}
root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
owner=${GH_REPO:-${GITHUB_REPOSITORY:-tugrahq/tugra}}
owner=${owner%%/*}
ns=${NAMESPACE:-tugra-verify}
port=${VERIFY_PORT:-18080}
release=tugra
chart=oci://ghcr.io/$owner/charts/tugra
work=$(mktemp -d)
pf=

context=$(kubectl config current-context)
case $context in
  k3d-* | kind-*) ;;
  *) echo "refusing to run in the context '$context': use a k3d or kind cluster of its own" >&2; exit 1 ;;
esac

cleanup() {
  status=$?
  if [[ $status != 0 ]]; then
    kubectl -n "$ns" get pods -o wide || true
    kubectl -n "$ns" logs -l app.kubernetes.io/name=tugra --tail=50 --all-containers --prefix || true
    kubectl -n "$ns" describe pods -l app.kubernetes.io/name=tugra | tail -40 || true
  fi
  if [[ -n "$pf" ]]; then kill "$pf" 2>/dev/null || true; fi
  helm -n "$ns" uninstall "$release" >/dev/null 2>&1 || true
  kubectl delete namespace "$ns" --wait=false >/dev/null 2>&1 || true
  rm -rf "$work"
  exit $status
}
trap cleanup EXIT

fail() { echo "FAIL: $*" >&2; exit 1; }

echo "== The chart $chart:$version"
helm pull "$chart" --version "$version" --untar --untardir "$work/chart" ||
  fail "cannot pull $chart:$version without a login. It was not pushed, or the package is private: the owner makes it public once, in the package settings on GitHub."
published=$work/chart/tugra
[[ "$(helm show chart "$published" | sed -n 's/^version: *//p')" == "$version" ]] || fail "the version of the chart is not $version"
[[ "$(helm show chart "$published" | sed -n 's/^appVersion: *"\{0,1\}\([^"]*\)"\{0,1\}$/\1/p')" == "$version" ]] || fail "the appVersion of the chart is not $version"
# The chart on the registry is the chart of the tag: every file that it holds is
# the file of the tag (helm packs Chart.yaml again, so that one is compared by
# what it renders), and both render the same.
if git -C "$root" rev-parse --verify -q "refs/tags/$tag^{tree}" >/dev/null; then
  mkdir -p "$work/source"
  git -C "$root" archive "$tag" charts/tugra | tar -x -C "$work/source"
  source=$work/source/charts/tugra
  while IFS= read -r file; do
    [[ "$file" != Chart.yaml ]] || continue
    cmp -s "$source/$file" "$published/$file" || fail "$file of the chart on the registry differs from the tag $tag"
  done < <(cd "$published" && find . -type f | sed 's#^\./##' | sort)
  required=(--set publicUrl=https://id.example.com --set database.existingSecret=db --set encryption.existingSecret=enc)
  [[ "$(helm template t "$source" "${required[@]}")" == "$(helm template t "$published" "${required[@]}")" ]] ||
    fail "the chart on the registry renders differently from charts/tugra of the tag $tag"
  echo "the chart is the one of the tag"
else
  echo "::warning::the tag $tag is not in this checkout, so the chart is not compared with its source"
fi

kubectl delete namespace "$ns" --ignore-not-found --wait=true
kubectl create namespace "$ns"
kubectl -n "$ns" apply -f "$root/scripts/helm/postgres.yaml" >/dev/null
kubectl -n "$ns" rollout status deploy/postgres --timeout=300s

provisioner_secret=$(openssl rand -hex 32)
admin_email=admin@verify.test
admin_password=$(openssl rand -hex 16)
user_email=ada@acme.test
user_password=$(openssl rand -hex 16)
kubectl -n "$ns" create secret generic tugra-database \
  --from-literal=database-url='postgres://postgres@postgres:5432/tugra?sslmode=disable' >/dev/null
kubectl -n "$ns" create secret generic tugra-encryption --from-literal=encryption-key="$(openssl rand -base64 32)" >/dev/null
kubectl -n "$ns" create secret generic tugra-admin --from-literal=admin-password="$admin_password" >/dev/null
kubectl -n "$ns" create secret generic tugra-clients --from-literal=provisioner="$provisioner_secret" >/dev/null

origin=http://localhost:$port
cat >"$work/values.yaml" <<YAML
# The image of the chart is the published one, by the digest that was verified.
image:
  digest: $digest
publicUrl: $origin
database:
  existingSecret: tugra-database
encryption:
  existingSecret: tugra-encryption
admin:
  email: $admin_email
  existingSecret: tugra-admin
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
        clients:
          - id: app
            name: App
            public: true
            grants: [authorization_code]
            redirect_uris: [$origin/cb]
            scopes: [openid, profile, email]
extraEnv:
  - name: PROVISIONER_SECRET
    valueFrom:
      secretKeyRef: {name: tugra-clients, key: provisioner}
YAML

echo "== helm install $chart --version $version"
helm -n "$ns" install "$release" "$chart" --version "$version" -f "$work/values.yaml" --wait --timeout 8m
kubectl -n "$ns" rollout status deploy/"$release" --timeout=120s
ready=$(kubectl -n "$ns" get deploy "$release" -o jsonpath='{.status.readyReplicas}')
[[ "$ready" == 2 ]] || fail "ready replicas: $ready, want 2"
running=$(kubectl -n "$ns" get pods -l app.kubernetes.io/name=tugra -o jsonpath='{.items[*].status.containerStatuses[*].imageID}')
[[ " $running " == *"@$digest "* ]] || fail "the pods do not run the verified digest $digest: $running"

kubectl -n "$ns" port-forward "svc/$release" "$port:8080" >/dev/null &
pf=$!
for _ in $(seq 30); do curl -sf "localhost:$port/readyz" >/dev/null && break; sleep 1; done
curl -sf "localhost:$port/readyz" >/dev/null || fail "/readyz does not answer"
curl -sf "localhost:$port/admin/" | grep -q 'id="root"' || fail "the image does not serve the panel"

# A user for the sign-in. The management API is used the way the documentation tells.
token=$(curl -sf -u "provisioner:$provisioner_secret" -d grant_type=client_credentials -d audience=tugra \
  "localhost:$port/system/oauth/token" | jq -er .access_token)
curl -sf -H "Authorization: Bearer $token" -H 'Content-Type: application/json' \
  -d "{\"email\":\"$user_email\",\"name\":\"Ada\",\"password\":\"$user_password\"}" \
  "localhost:$port/api/v1/tenants/acme/users" >/dev/null || fail "the management API did not create a user"

if grep -rqs 'helm.sh/hook.*test' "$published/templates"; then
  echo "== helm test"
  helm -n "$ns" test "$release" --timeout 5m
else
  echo "the chart has no tests (helm test is not run)"
fi

echo "== The panel and a plain OpenID Connect client, in a browser"
(
  cd "$root/web"
  export TUGRA_VERIFY_ORIGIN=$origin TUGRA_VERIFY_ADMIN=$admin_email TUGRA_VERIFY_ADMIN_PASSWORD=$admin_password \
    TUGRA_VERIFY_TENANT=acme TUGRA_VERIFY_CLIENT=app TUGRA_VERIFY_USER=$user_email TUGRA_VERIFY_USER_PASSWORD=$user_password
  ./node_modules/.bin/playwright test -c playwright.release.config.ts
)
echo "install check passed for $tag"
