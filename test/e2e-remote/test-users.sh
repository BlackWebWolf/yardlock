#!/usr/bin/env bash
# Test IdP users of a test install (chart environment: test + testIdentityProvider.enabled). Idempotent; prints no
# secret. Users are generated once into Secret yardlock-test-users (users.json, passwords, tokens.env, tokens.json,
# client-secret); every run renders from it:
#   yardlock-devidp  config.json                (testIdentityProvider.configSecret)
#   yardlock-oidc    client-secret              (secrets.oidcClientSecret; config.oidc.clientId: yardlock-test)
#   yardlock-auth    devidp-client-secret       (secrets.authProviders; other keys kept)
#   yardlock-tokens  tokens.json                (secrets.apiTokens; the users' token hashes merged, others kept)
# Usage: KUBECONFIG=... test/e2e-remote/test-users.sh https://yardlock-test.example.com [namespace]
set -euo pipefail
DIR=$(cd "$(dirname "$0")" && pwd)
URL=${1:?usage: $0 PUBLIC_URL [NAMESPACE]}
NS=${2:-yardlock}
umask 077
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

k() { kubectl -n "$NS" "$@"; }
exists() { k get secret "$1" >/dev/null 2>&1; }
key() { k get secret "$1" -o "jsonpath={.data.${2//./\\.}}" | base64 -d; }
put_key() { # secret key file: sets one key, keeps the others
	if exists "$1"; then
		python3 -I -c 'import base64,json,sys; print(json.dumps({"data": {sys.argv[1]: base64.b64encode(open(sys.argv[2], "rb").read()).decode()}}))' \
			"$2" "$3" >"$work/patch.json"
		k patch secret "$1" --type merge --patch-file "$work/patch.json" >/dev/null
	else
		k create secret generic "$1" --from-file="$2=$3" >/dev/null
	fi
	echo "secret/$1 $2 set"
}

kubectl get namespace "$NS" >/dev/null
if ! exists yardlock-test-users; then
	python3 -I "$DIR/test-users.py" new "$work/new"
	args=()
	for f in "$work"/new/*; do args+=(--from-file="$f"); done
	k create secret generic yardlock-test-users "${args[@]}" >/dev/null
	echo "secret/yardlock-test-users created"
fi
mkdir "$work/tu"
for f in users.json tokens.json client-secret; do key yardlock-test-users "$f" >"$work/tu/$f"; done
python3 -I "$DIR/test-users.py" devidp "$work/tu" "$URL" >"$work/config.json"
put_key yardlock-devidp config.json "$work/config.json"
put_key yardlock-oidc client-secret "$work/tu/client-secret"
put_key yardlock-auth devidp-client-secret "$work/tu/client-secret"
if exists yardlock-tokens; then key yardlock-tokens tokens.json >"$work/old-tokens.json"; else : >"$work/old-tokens.json"; fi
python3 -I "$DIR/test-users.py" merge-tokens "$work/old-tokens.json" "$work/tu/tokens.json" >"$work/tokens.json"
put_key yardlock-tokens tokens.json "$work/tokens.json"
echo "passwords: kubectl -n $NS get secret yardlock-test-users -o jsonpath='{.data.passwords}' | base64 -d"
