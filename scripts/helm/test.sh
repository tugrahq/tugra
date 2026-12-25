#!/usr/bin/env bash
# Template tests of the Helm chart. Needs only helm. Run from anywhere:
#   scripts/helm/test.sh
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
chart="$root/charts/tugra"
failed=0

fail() { echo "FAIL: $*" >&2; failed=1; }
render() { helm template t "$chart" "$@"; }

required=(--set publicUrl=https://id.example.com --set database.existingSecret=db --set encryption.existingSecret=enc)

echo "== lint"
helm lint "$chart" -f "$chart/ci/minimal.yaml" --strict
helm lint "$chart" -f "$chart/ci/full.yaml" --strict

echo "== a missing or wrong required value is refused"
expect_error() { # description, expected text, helm arguments...
  local what=$1 text=$2 out
  shift 2
  if out=$(render "$@" 2>&1); then
    fail "$what: helm template succeeded"
  elif ! grep -q -- "$text" <<<"$out"; then
    fail "$what: the error does not say '$text': $out"
  fi
}
expect_error "no publicUrl" "publicUrl" --set database.existingSecret=db --set encryption.existingSecret=enc
expect_error "no database secret" "database" --set publicUrl=https://id.example.com --set encryption.existingSecret=enc
expect_error "no encryption secret" "encryption" --set publicUrl=https://id.example.com --set database.existingSecret=db
expect_error "url with user info" "publicUrl" "${required[@]}" --set publicUrl=https://user:pw@id.example.com
expect_error "url without scheme" "publicUrl" "${required[@]}" --set publicUrl=id.example.com
expect_error "latest tag" "tag" "${required[@]}" --set image.tag=latest
expect_error "retention too short" "auditRetentionDays" "${required[@]}" --set auditRetentionDays=7
expect_error "proxy range of everything" "trustedProxies" "${required[@]}" --set 'trustedProxies={0.0.0.0/0}'
expect_error "ingress without host" "hosts" "${required[@]}" --set ingress.enabled=true
expect_error "two configuration sources" "only one of" "${required[@]}" --set config.inline=x --set config.existingConfigMap=y
expect_error "unknown value" "additional" "${required[@]}" --set nope=1

echo "== defaults"
out=$(render -f "$chart/ci/minimal.yaml")
grep -q 'image: "ghcr.io/tugrahq/tugra:'"$(sed -n 's/^appVersion: "\(.*\)".*/\1/p' "$chart/Chart.yaml")"'"' <<<"$out" || fail "the image tag is not the app version"
grep -q 'kind: PodDisruptionBudget' <<<"$out" || fail "no PodDisruptionBudget by default"
! grep -q 'kind: Ingress' <<<"$out" || fail "Ingress without being asked"
! grep -q 'kind: ServiceMonitor' <<<"$out" || fail "ServiceMonitor without being asked"
! grep -q 'kind: PrometheusRule' <<<"$out" || fail "PrometheusRule without being asked"
! grep -q 'grafana_dashboard' <<<"$out" || fail "dashboard ConfigMap without being asked"
! grep -q 'kind: ConfigMap' <<<"$out" || fail "ConfigMap without a configuration file"
! grep -q 'TUGRA_CONFIG' <<<"$out" || fail "TUGRA_CONFIG without a configuration file"
! grep -q 'kind: Secret' <<<"$out" || fail "the chart renders a Secret"
! grep -q 'latest' <<<"$out" || fail "latest in the output"
for want in 'path: /healthz' 'path: /readyz' 'runAsUser: 65532' 'readOnlyRootFilesystem: true' \
  'allowPrivilegeEscalation: false' 'drop: \[ALL\]' 'type: RuntimeDefault' 'automountServiceAccountToken: false' \
  'maxUnavailable: 0' 'startupProbe:'; do
  grep -q -- "$want" <<<"$out" || fail "missing: $want"
done
grep -q 'replicas: 2' <<<"$out" || fail "not two replicas by default"

echo "== alert rules and dashboard"
obs=$(render "${required[@]}" --set prometheusRule.enabled=true --set grafana.dashboard.enabled=true --set 'grafana.dashboard.annotations.grafana_folder=Tugra')
grep -q 'kind: PrometheusRule' <<<"$obs" || fail "no PrometheusRule when asked"
grep -q 'alert: TugraSignInFailureSpike' <<<"$obs" || fail "the rules are not in the PrometheusRule"
grep -q 'grafana_dashboard: "1"' <<<"$obs" || fail "the dashboard ConfigMap has no sidecar label"
grep -q 'grafana_folder: Tugra' <<<"$obs" || fail "the dashboard annotation is missing"
grep -q '"uid": "tugra-overview"' <<<"$obs" || fail "the dashboard is not in the ConfigMap"

echo "== every variable of the binary"
full=$(render -f "$chart/ci/full.yaml")
for name in TUGRA_PUBLIC_URL TUGRA_DATABASE_URL TUGRA_ENCRYPTION_KEY TUGRA_ENCRYPTION_DECRYPT_KEYS \
  TUGRA_TRUSTED_PROXIES TUGRA_OUTBOUND_ALLOWED_HOSTS TUGRA_OUTBOUND_ALLOW_LOOPBACK_HTTP TUGRA_AUDIT_RETENTION_DAYS TUGRA_PANEL_ENABLED TUGRA_LISTEN_ADDR TUGRA_CONFIG TUGRA_ADMIN_EMAIL TUGRA_ADMIN_PASSWORD; do
  grep -q -- "name: $name\$" <<<"$full" || fail "$name is not set"
done
# The variables that the binary reads are all covered: keep this list in step with internal/config.
for name in $(grep -o '"TUGRA_[A-Z_]*"' "$root/internal/config/config.go" | tr -d '"' | sort -u); do
  grep -q -- "name: $name\$" <<<"$full" || fail "the binary reads $name and the chart does not set it"
done
grep -q 'TUGRA_ADMIN_USERNAME' <<<"$(render "${required[@]}" --set admin.username=root)" || fail "admin.username is not set"
# Secrets are referenced, and the plain values are not secrets.
grep -A3 'name: TUGRA_DATABASE_URL' <<<"$full" | grep -q secretKeyRef || fail "the database URL is not from a Secret"
grep -A3 'name: TUGRA_ENCRYPTION_KEY' <<<"$full" | grep -q secretKeyRef || fail "the encryption key is not from a Secret"
grep -A3 'name: TUGRA_ADMIN_PASSWORD' <<<"$full" | grep -q secretKeyRef || fail "the admin password is not from a Secret"
grep -q 'value: "10.0.0.0/8,2001:db8::1"' <<<"$full" || fail "the trusted proxies are wrong"
grep -q 'value: "idp.corp.example,ldap.corp.example:636,10.20.0.0/16"' <<<"$full" || fail "the outbound allowed hosts are wrong"
! grep -q 'TUGRA_OUTBOUND' <<<"$(render "${required[@]}")" || fail "an outbound setting is set by default"
! grep -q 'TUGRA_LDAP_ALLOW_PLAIN' <<<"$(render "${required[@]}")" || fail "plain LDAP is allowed by default"
grep -q 'value: "365"' <<<"$full" || fail "the retention is wrong"
grep -A1 'name: TUGRA_PANEL_ENABLED' <<<"$full" | grep -q 'value: "false"' || fail "the panel is not turned off"
! grep -q 'TUGRA_PANEL_ENABLED' <<<"$(render "${required[@]}")" || fail "the panel setting is set by default"
! grep -q 'kind: Secret' <<<"$full" || fail "the chart renders a Secret"

echo "== the configuration file"
grep -q 'checksum/config:' <<<"$full" || fail "no checksum of the inline file, a change would not restart the pods"
a=$(grep 'checksum/config' <<<"$full")
b=$(render -f "$chart/ci/full.yaml" --set-string 'config.inline=version: 1' | grep 'checksum/config')
[[ "$a" != "$b" ]] || fail "the checksum does not change with the file"
existing=$(render "${required[@]}" --set config.existingConfigMap=mine --set config.key=my.yaml)
grep -q 'name: mine' <<<"$existing" || fail "the existing ConfigMap is not mounted"
grep -q 'value: "/etc/tugra/my.yaml"' <<<"$existing" || fail "TUGRA_CONFIG does not follow the key"
! grep -q 'kind: ConfigMap' <<<"$existing" || fail "a ConfigMap next to an existing one"

echo "== exposure"
paths=$(grep -- '- path:' <<<"$full" | tr -d ' ' | sort | tr '\n' ' ')
[[ "$paths" == "-path:/api -path:/system -path:/t " ]] || fail "ingress paths with the management API: $paths"
paths=$(grep -- '- path:' <<<"$(render -f "$chart/ci/full.yaml" --set ingress.exposeManagementApi=false)" | tr -d ' ' | sort | tr '\n' ' ')
[[ "$paths" == "-path:/system -path:/t " ]] || fail "ingress paths: $paths"
panel=$(render -f "$chart/ci/full.yaml" --set ingress.exposeManagementApi=false --set ingress.exposePanel=true)
paths=$(grep -- '- path:' <<<"$panel" | tr -d ' ' | sort | tr '\n' ' ')
[[ "$paths" == "-path:/admin -path:/api -path:/system -path:/t " ]] || fail "ingress paths with the panel: $paths"
for p in /metrics /healthz /readyz; do
  ! grep -q -- "- path: ${p}" <<<"$full" || fail "the Ingress publishes $p"
done
grep -q 'kind: ServiceMonitor' <<<"$full" || fail "no ServiceMonitor"
grep -A25 'kind: ServiceMonitor' <<<"$full" | grep -q 'path: /metrics' || fail "the ServiceMonitor does not scrape /metrics"

echo "== network policy"
! grep -q 'kind: NetworkPolicy' <<<"$out" || fail "NetworkPolicy without being asked"
np=(--set networkPolicy.enabled=true)
expect_error "network policy without ingress peers" "ingressFrom" "${required[@]}" "${np[@]}" --set 'networkPolicy.egress.postgresql.to[0].podSelector.matchLabels.a=b'
expect_error "network policy without a database peer" "postgresql" "${required[@]}" "${np[@]}" --set 'networkPolicy.ingressFrom[0].namespaceSelector.matchLabels.a=b'
grep -q 'kind: NetworkPolicy' <<<"$full" || fail "no NetworkPolicy when asked"
netpol=$(sed -n '/kind: NetworkPolicy/,/^---/p' <<<"$full")
grep -q 'policyTypes: \[Ingress, Egress\]' <<<"$netpol" || fail "the NetworkPolicy does not limit both directions"
grep -q 'kubernetes.io/metadata.name: ingress-nginx' <<<"$netpol" || fail "the ingress peer is missing"
grep -q 'port: 5432' <<<"$netpol" || fail "no egress to PostgreSQL"
grep -q 'port: 53' <<<"$netpol" || fail "no egress to DNS"
grep -q 'port: 587' <<<"$netpol" || fail "no egress to SMTP"
grep -q 'cidr: 10.20.0.0/16' <<<"$netpol" || fail "the SMTP peer is missing"
nosmtp=$(render -f "$chart/ci/full.yaml" --set-json 'networkPolicy.egress.smtp.ports=[]' | sed -n '/kind: NetworkPolicy/,/^---/p')
! grep -q 'port: 587' <<<"$nosmtp" || fail "SMTP ports are open although none are listed"

! grep -q 'port: 443' <<<"$netpol" || fail "HTTPS is open although no ports are listed"
https=$(render -f "$chart/ci/full.yaml" --set-json 'networkPolicy.egress.https.ports=[443]' | sed -n '/kind: NetworkPolicy/,/^---/p')
grep -q 'port: 443' <<<"$https" || fail "no egress for HTTPS when its ports are listed"

echo "== switches"
! grep -q 'kind: PodDisruptionBudget' <<<"$(render "${required[@]}" --set podDisruptionBudget.enabled=false)" || fail "PodDisruptionBudget cannot be turned off"
grep -q 'minAvailable: 2' <<<"$full" || fail "minAvailable is not used"
grep -q 'image: "ghcr.io/tugrahq/tugra:1.2.3@sha256:' <<<"$(render "${required[@]}" --set image.tag=1.2.3 --set image.digest=sha256:$(printf 'a%.0s' {1..64}))" || fail "the digest is not used"
! grep -q 'kind: ServiceAccount' <<<"$(render "${required[@]}" --set serviceAccount.create=false)" || fail "ServiceAccount cannot be turned off"

echo "== the Argo CD example (docs/guides/argocd-install.md)"
app="$root/examples/argocd-install/application.yaml"
values=$(mktemp)
trap 'rm -f "$values"' EXIT
python3 -I - "$app" "$chart/Chart.yaml" "$values" <<'PY' || fail "the Argo CD example is not valid"
import json, re, sys, yaml
app = yaml.safe_load(open(sys.argv[1]))
chart = yaml.safe_load(open(sys.argv[2]))
src = app["spec"]["source"]
assert app["kind"] == "Application" and app["apiVersion"] == "argoproj.io/v1alpha1"
assert src["chart"] == "tugra" and src["repoURL"] == "ghcr.io/tugrahq/charts", "the chart is not the published one"
assert src["targetRevision"] == chart["version"], "targetRevision %s is not the chart version %s" % (src["targetRevision"], chart["version"])
assert re.fullmatch(r"\d+\.\d+\.\d+", src["targetRevision"]), "targetRevision is not pinned"
assert "valuesObject" in src["helm"] and "values" not in src["helm"] and "parameters" not in src["helm"], "values only as valuesObject"
assert app["spec"]["destination"]["namespace"] == "tugra"
assert "CreateNamespace=true" in app["spec"]["syncPolicy"]["syncOptions"]
json.dump(src["helm"]["valuesObject"], open(sys.argv[3], "w"))
PY
# The values pass the schema and render, and the example holds no Secret and no secret value.
helm template tugra "$chart" -f "$values" >/dev/null || fail "the values of the Argo CD example do not render"
! grep -q 'kind: Secret' "$app" || fail "the Argo CD example holds a Secret"
! grep -Eq 'sha256|password:|-----BEGIN|://[^/ ]*:[^/ @]+@' "$app" || fail "the Argo CD example holds a secret value"

if [[ $failed != 0 ]]; then
  echo "chart tests FAILED" >&2
  exit 1
fi
echo "chart tests passed"
