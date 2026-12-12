#!/bin/sh
# npm through Yardlock feeds. Env: E2E_HOST, ALICE_TOKEN, NPM_PKG, NPM_VER, NPM_BLOCKED_VER, NPM_FEEDS.
# Prints one "RESULT|PASS|FAIL|step|detail" line per check.
set -u
B="https://$E2E_HOST"
res() { printf 'RESULT|%s|%s|%s\n' "$1" "$2" "$(printf '%s' "$3" | tr '\n|' '  ' | cut -c1-300)"; }

install() { # feed version -> exit code; output in $out
	d=$(mktemp -d)
	printf '{"name":"e2e","version":"1.0.0","private":true}\n' >"$d/package.json"
	printf 'registry=%s/%s/npm/\n//%s/%s/npm/:_authToken=%s\n' "$B" "$1" "$E2E_HOST" "$1" "$ALICE_TOKEN" >"$d/.npmrc"
	chmod 600 "$d/.npmrc"
	out=$(cd "$d" && npm install --no-save --no-audit --no-fund --prefer-online --cache "$d/.cache" "$NPM_PKG@$2" 2>&1)
	rc=$?
	if [ "$rc" = 0 ]; then
		out=$(cd "$d" && node -e "require('$NPM_PKG'); console.log('loaded')" 2>&1) || rc=1
	fi
	rm -rf "$d"
	return "$rc"
}

for feed in $NPM_FEEDS; do
	if install "$feed" "$NPM_VER"; then
		res PASS "npm install $NPM_PKG@$NPM_VER from $feed" "module loads"
	else
		res FAIL "npm install $NPM_PKG@$NPM_VER from $feed" "$(printf '%s' "$out" | tail -c 300)"
	fi
done
if install sandbox "$NPM_BLOCKED_VER"; then
	res FAIL "npm install $NPM_PKG@$NPM_BLOCKED_VER (not approved) is refused" "installed"
else
	res PASS "npm install $NPM_PKG@$NPM_BLOCKED_VER (not approved) is refused" "$(printf '%s' "$out" | grep -o 'E[A-Z0-9]*' | head -1)"
fi
