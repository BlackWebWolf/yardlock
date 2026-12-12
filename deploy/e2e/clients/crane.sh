#!/bin/sh
# OCI pulls through Yardlock with crane (docker pull speaks the same protocol). Env: E2E_HOST, ALICE_TOKEN, OCI_REPO
# (path under the feed, e.g. library/busybox), OCI_TAG, OCI_DIGEST, OCI_FEEDS, OCI_BLOCKED (repo@digest not approved).
set -u
res() { printf 'RESULT|%s|%s|%s\n' "$1" "$2" "$(printf '%s' "$3" | tr '\n|' '  ' | cut -c1-300)"; }
DOCKER_CONFIG=$(mktemp -d)
export DOCKER_CONFIG
trap 'rm -rf "$DOCKER_CONFIG"' EXIT
printf '%s' "$ALICE_TOKEN" | crane auth login "$E2E_HOST" -u alice --password-stdin >/dev/null 2>&1 ||
	res FAIL "crane auth login" "login refused"

pull() { # step ref
	d=$(mktemp -d)
	if out=$(crane pull --platform linux/arm64 "$2" "$d/img.tar" 2>&1) && [ -s "$d/img.tar" ]; then
		res PASS "$1" "$(wc -c <"$d/img.tar" | tr -d ' ') bytes"
	else
		res FAIL "$1" "$out"
	fi
	rm -rf "$d"
}

first=${OCI_FEEDS%% *}
if got=$(crane digest "$E2E_HOST/$first/$OCI_REPO:$OCI_TAG" 2>&1) && [ "$got" = "$OCI_DIGEST" ]; then
	res PASS "crane digest $OCI_REPO:$OCI_TAG in $first resolves to the approved digest" "$got"
else
	res FAIL "crane digest $OCI_REPO:$OCI_TAG in $first resolves to the approved digest" "$got"
fi
pull "crane pull $OCI_REPO:$OCI_TAG by tag from $first" "$E2E_HOST/$first/$OCI_REPO:$OCI_TAG"
for feed in $OCI_FEEDS; do
	pull "crane pull $OCI_REPO@$(printf '%s' "$OCI_DIGEST" | cut -c1-19) by digest from $feed" "$E2E_HOST/$feed/$OCI_REPO@$OCI_DIGEST"
done
if out=$(crane manifest "$E2E_HOST/$first/$OCI_BLOCKED" 2>&1); then
	res FAIL "crane manifest $OCI_BLOCKED (not approved in $first) is refused" "served"
else
	res PASS "crane manifest $OCI_BLOCKED (not approved in $first) is refused" "$(printf '%s' "$out" | grep -o 'https://[^ "]*requests/new[^ "]*' | head -1)"
fi
