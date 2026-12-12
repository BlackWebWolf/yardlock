#!/bin/sh
# helm repo add + helm pull through the Yardlock chart repository of each feed. Env: E2E_HOST, ALICE_TOKEN,
# HELM_PKG (<alias>/<chart>; empty skips), HELM_VER, HELM_BLOCKED_VER, HELM_FEEDS; SSL_CERT_FILE names the gateway CA
# when it is not a public one. Prints one "RESULT|PASS|FAIL|step|detail" line per check.
set -u
B="https://$E2E_HOST"
res() { printf 'RESULT|%s|%s|%s\n' "$1" "$2" "$(printf '%s' "$3" | tr '\n|' '  ' | cut -c1-300)"; }
[ -n "${HELM_PKG:-}" ] || exit 0
if ! command -v helm >/dev/null; then
	res FAIL "helm client" "no helm in the client image"
	exit 0
fi
alias=${HELM_PKG%%/*}
chart=${HELM_PKG#*/}
ca=""
if [ -n "${SSL_CERT_FILE:-}" ] && [ -f "$SSL_CERT_FILE" ]; then ca=$SSL_CERT_FILE; fi

pull() { # feed version -> exit code; output in $out
	d=$(mktemp -d) && mkdir "$d/out"
	export HELM_CONFIG_HOME="$d/config" HELM_CACHE_HOME="$d/cache" HELM_DATA_HOME="$d/data"
	out=$(helm repo add "$alias" "$B/$1/helm/$alias" --username token --password "$ALICE_TOKEN" ${ca:+--ca-file "$ca"} 2>&1 &&
		helm pull "$alias/$chart" --version "$2" --destination "$d/out" ${ca:+--ca-file "$ca"} 2>&1)
	rc=$?
	if [ "$rc" = 0 ] && [ ! -s "$d/out/$chart-$2.tgz" ]; then
		out="no $chart-$2.tgz after helm pull"
		rc=1
	fi
	rm -rf "$d"
	return "$rc"
}

for feed in $HELM_FEEDS; do
	if pull "$feed" "$HELM_VER"; then
		res PASS "helm pull $HELM_PKG $HELM_VER from $feed" "chart repository with token auth"
	else
		res FAIL "helm pull $HELM_PKG $HELM_VER from $feed" "$(printf '%s' "$out" | tail -c 300)"
	fi
done
if pull sandbox "$HELM_BLOCKED_VER"; then
	res FAIL "helm pull $HELM_PKG $HELM_BLOCKED_VER (not approved) is refused" "pulled"
elif printf '%s' "$out" | grep -qi 'not found'; then
	res PASS "helm pull $HELM_PKG $HELM_BLOCKED_VER (not approved) is refused" "not in the feed's index"
else
	res FAIL "helm pull $HELM_PKG $HELM_BLOCKED_VER (not approved) is refused" "$(printf '%s' "$out" | tail -c 300)"
fi
