#!/usr/bin/env bash
# make e2e-remote: the full end-to-end suite against a running Yardlock test install.
#   YARDLOCK_E2E_URL                 public URL of the install, e.g. https://yardlock-test.example.com (required)
#   YARDLOCK_E2E_TARGET              k8s (default; KUBECONFIG reaches the cluster) or local (a deploy/local compose
#                                    stack selected by YARDLOCK_LOCAL_*; see deploy/e2e/local-stack.sh)
#   YARDLOCK_E2E_NAMESPACE           namespace of the install (default yardlock)
#   YARDLOCK_E2E_RELEASE             Helm release name (default yardlock)
#   YARDLOCK_E2E_CLIENTS_NAMESPACE   namespace of the client Job (default yardlock-e2e, test/e2e-remote/namespace.yaml)
#   YARDLOCK_E2E_USERS_SECRET        Secret with the test users (default yardlock-test-users, test/e2e-remote/test-users.sh)
#   YARDLOCK_E2E_CA                  CA file when the URL's certificate is not publicly trusted
#   YARDLOCK_E2E_RESULTS             default deploy/e2e/results (gitignored)
#   YARDLOCK_E2E_UI=0                skip the Playwright UI specs
#   YARDLOCK_E2E_CLEANUP=1           reject held requests, revoke tokens and every version the suite approved, then exit
set -euo pipefail
E2E_DIR=$(cd "$(dirname "$0")" && pwd)
REPO_DIR=$(cd "$E2E_DIR/../.." && pwd)
URL=${YARDLOCK_E2E_URL:?set YARDLOCK_E2E_URL, e.g. https://yardlock-test.example.com}
export E2E_TARGET=${YARDLOCK_E2E_TARGET:-k8s}
RESULTS=${YARDLOCK_E2E_RESULTS:-$E2E_DIR/results}
export E2E_NAMESPACE=${YARDLOCK_E2E_NAMESPACE:-yardlock} E2E_RELEASE=${YARDLOCK_E2E_RELEASE:-yardlock}
export E2E_CLIENTS_NAMESPACE=${YARDLOCK_E2E_CLIENTS_NAMESPACE:-yardlock-e2e} E2E_USERS_SECRET=${YARDLOCK_E2E_USERS_SECRET:-yardlock-test-users}
export E2E_CA=${YARDLOCK_E2E_CA:-}
case "$E2E_TARGET" in
k8s)
	kubectl -n "$E2E_NAMESPACE" get secret "$E2E_USERS_SECRET" >/dev/null || { echo "no Secret $E2E_USERS_SECRET in namespace $E2E_NAMESPACE (KUBECONFIG? test/e2e-remote/test-users.sh)" >&2; exit 1; }
	kubectl get namespace "$E2E_CLIENTS_NAMESPACE" >/dev/null || { echo "namespace $E2E_CLIENTS_NAMESPACE missing: kubectl apply -f test/e2e-remote/namespace.yaml" >&2; exit 1; }
	;;
local) ;;
*) echo "YARDLOCK_E2E_TARGET must be k8s or local" >&2; exit 2 ;;
esac
if [ -z "${DOCKER_HOST:-}" ] && [ -S "$HOME/.colima/default/docker.sock" ]; then export DOCKER_HOST="unix://$HOME/.colima/default/docker.sock"; fi

mkdir -p "$RESULTS"
creds=$(mktemp -d)
trap 'rm -rf "$creds"' EXIT
"$E2E_DIR/hook.sh" creds "$creds"
[ -n "${YARDLOCK_E2E_CA:-}" ] && export NODE_EXTRA_CA_CERTS="$YARDLOCK_E2E_CA"

rc=0
E2E_URL="$URL" E2E_CREDS="$creds" E2E_RESULTS="$RESULTS" E2E_HOOK="$E2E_DIR/hook.sh" E2E_CLEANUP="${YARDLOCK_E2E_CLEANUP:-0}" \
	node "$E2E_DIR/suite.mjs" || rc=1
[ "${YARDLOCK_E2E_CLEANUP:-0}" = 1 ] && exit "$rc"

ui=skipped
if [ "${YARDLOCK_E2E_UI:-1}" = 1 ]; then
	(cd "$REPO_DIR/web" && [ -d node_modules ] || npm ci --no-audit --no-fund >/dev/null)
	(cd "$REPO_DIR/web" && npx playwright install chromium >/dev/null)
	if (cd "$REPO_DIR/web" && E2E_URL="$URL" E2E_CREDS="$creds" E2E_INSECURE_TLS="$([ -n "${YARDLOCK_E2E_CA:-}" ] && echo 1)" PLAYWRIGHT_JUNIT_OUTPUT_NAME="$RESULTS/ui.junit.xml" \
		npx playwright test -c playwright.remote.config.ts); then ui=passed; else ui=failed; rc=1; fi
fi

python3 -I - "$RESULTS" "$ui" >"$RESULTS/summary.md" <<'PY'
import os, sys, xml.etree.ElementTree as ET
out, ui = sys.argv[1], sys.argv[2]
print("# Yardlock e2e results\n")
for f in ("suite.junit.xml", "ui.junit.xml"):
    p = os.path.join(out, f)
    if not os.path.exists(p):
        continue
    root = ET.parse(p).getroot()
    suites = [root] if root.tag == "testsuite" else root.findall("testsuite")
    n = sum(int(s.get("tests", 0)) for s in suites)
    fl = sum(int(s.get("failures", 0)) + int(s.get("errors", 0)) for s in suites)
    sk = sum(int(s.get("skipped", 0)) for s in suites)
    print("- `%s`: %d tests, %d passed, %d failed, %d skipped" % (f, n, n - fl - sk, fl, sk))
print("- UI specs: %s\n" % ui)
md = os.path.join(out, "suite.md")
if os.path.exists(md):
    print(open(md).read())
PY
echo "e2e: $([ "$rc" = 0 ] && echo PASS || echo FAIL); results in $RESULTS (summary.md, *.junit.xml)"
exit "$rc"
