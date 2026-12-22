#!/usr/bin/env bash
# OWASP ZAP against a running Tugra (scripts/dast/up.sh), the same scans that the
# nightly jobs `zap-baseline` and `zap-api` run with the official actions:
#
#   scripts/dast/zap.sh baseline   passive scan of the public endpoints, the sign-in page and the panel
#   scripts/dast/zap.sh api        scan of the management API, from docs/openapi.json
#   scripts/dast/zap.sh            both
#   scripts/dast/zap.sh prepare    only the files that the scans read (the nightly jobs use the official actions)
#   scripts/dast/zap.sh options    the ZAP options that carry the token of the API scan
#
# Fails on an alert of medium risk or higher that .zap/rules.tsv does not
# accept (scripts/dast/zap_check.py). The reports are in $DAST_DIR/zap.
set -euo pipefail

root=$(cd "$(dirname "$0")/../.." && pwd)
DAST_DIR=${DAST_DIR:-${RUNNER_TEMP:-/tmp}/tugra-dast}
# shellcheck disable=SC1091
source "$DAST_DIR/env"
export ADA_ID
image=ghcr.io/zaproxy/zaproxy:2.17.1@sha256:d0fa70b1d435b883ed66ab97f8b50a5406dc75e9fbaeef80a8884293c8f9437c
out=$DAST_DIR/zap
mkdir -p "$out"
chmod 777 "$out" # ZAP runs as another user
cp "$root/.zap/rules.tsv" "$out/rules.tsv"
# ZAP fills a path parameter with its own name unless the spec has an example,
# and every request would end in a 404. The examples are what up.sh made.
python3 - "$root/docs/openapi.json" "$out/openapi.json" <<'PY'
import json, os, sys

known = {"tenant": "scan", "user": os.environ["ADA_ID"], "role": "reader", "client": "web", "permission": "invoice:read", "slot": "1"}
spec = json.load(open(sys.argv[1]))
for methods in spec["paths"].values():
    for operation in methods.values():
        for parameter in operation.get("parameters", []):
            if parameter["in"] == "path" and parameter["name"] in known:
                parameter["example"] = known[parameter["name"]]
json.dump(spec, open(sys.argv[2], "w"))
PY
zap() { docker run --rm --network host -v "$out:/zap/wrk:rw" "$image" "$@"; }

# The targets of the passive scan. ZAP follows the links of each one.
challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM # a PKCE challenge (RFC 7636, appendix B)
authorize="$TUGRA_URL/t/scan/authorize?client_id=web&redirect_uri=http%3A%2F%2F127.0.0.1%3A9%2Fcallback&response_type=code&scope=openid&state=zap&code_challenge=$challenge&code_challenge_method=S256"
# name|URL|options of zap-baseline.py
targets=(
  "signin|$authorize|"
  "discovery|$TUGRA_URL/t/scan/.well-known/openid-configuration|"
  "keys|$TUGRA_URL/t/scan/.well-known/jwks.json|"
  "metrics|$TUGRA_URL/metrics|"
  "panel|$TUGRA_URL/admin/|"
)

baseline() {
  local entry name url options status=0
  for entry in "${targets[@]}"; do
    IFS='|' read -r name url options <<<"$entry"
    # Exit code 2 is a warning, which the check below judges.
    # shellcheck disable=SC2086
    zap zap-baseline.py -t "$url" -c rules.tsv -J "baseline-$name.json" -r "baseline-$name.html" -I $options || [[ $? -eq 2 ]] || status=$?
  done
  [[ $status -eq 0 ]] || return "$status"
  python3 "$root/scripts/dast/zap_check.py" "$root/.zap/rules.tsv" "$out"/baseline-*.json
}

# The options of ZAP that add the token of a system client to every request.
# The token lives for ten minutes, which is the limit of the scan.
options() {
  local reply token
  reply=$(curl -sf -u "dast:$DAST_SECRET" -d grant_type=client_credentials -d audience=tugra "$TUGRA_URL/system/oauth/token")
  token=$(python3 -c 'import json,sys; print(json.load(sys.stdin)["access_token"])' <<<"$reply")
  echo "-z \"-config replacer.full_list(0).description=auth -config replacer.full_list(0).enabled=true -config replacer.full_list(0).matchtype=REQ_HEADER -config replacer.full_list(0).matchstr=Authorization -config replacer.full_list(0).regex=false -config replacer.full_list(0).replacement=Bearer\\ $token\""
}

api() {
  eval "set -- $(options)"
  zap zap-api-scan.py -t openapi.json -f openapi -O "$TUGRA_URL/api/v1" -c rules.tsv -J api.json -r api.html -I "$@" || [[ $? -eq 2 ]]
  python3 "$root/scripts/dast/zap_check.py" "$root/.zap/rules.tsv" "$out/api.json"
}

case ${1:-all} in
baseline) baseline ;;
api) api ;;
prepare) ;;
options) options ;;
all) baseline && api ;;
*)
  echo "usage: $0 [baseline|api]" >&2
  exit 2
  ;;
esac
