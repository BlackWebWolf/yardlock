#!/bin/sh
# go build through the Yardlock GOPROXY feeds; the checksum database is reached through the gateway too.
# Env: E2E_HOST, ALICE_TOKEN, GO_MOD, GO_VER, GO_PKG (import path in GO_MOD), GO_BLOCKED_VER, GO_FEEDS.
# Prints one "RESULT|PASS|FAIL|step|detail" line per check.
set -u
B="https://$E2E_HOST"
res() { printf 'RESULT|%s|%s|%s\n' "$1" "$2" "$(printf '%s' "$3" | tr '\n|' '  ' | cut -c1-300)"; }
[ -n "${GO_MOD:-}" ] || exit 0
if ! command -v go >/dev/null; then
	res FAIL "go client" "no go toolchain in the client image"
	exit 0
fi

build() { # feed version -> exit code; output in $out
	d=$(mktemp -d)
	printf '#!/bin/sh\nprintf "%%s/\\n\\nAuthorization: Bearer %%s\\n\\n" "%s" "%s"\n' "$B" "$ALICE_TOKEN" >"$d/auth.sh"
	chmod 700 "$d/auth.sh"
	mkdir "$d/app"
	printf 'module e2e\n\ngo 1.21\n\nrequire %s %s\n' "$GO_MOD" "$2" >"$d/app/go.mod"
	printf 'package main\n\nimport _ "%s"\n\nfunc main() {}\n' "$GO_PKG" >"$d/app/main.go"
	out=$(cd "$d/app" && env GOPROXY="$B/$1/go" GOAUTH="command $d/auth.sh" GOFLAGS="-mod=mod -modcacherw" GONOSUMDB= GOPRIVATE= \
		GOTOOLCHAIN=local GOPATH="$d/gopath" GOCACHE="$d/cache" CGO_ENABLED=0 go build -o "$d/app.bin" . 2>&1)
	rc=$?
	if [ "$rc" = 0 ] && ! grep -q "^$GO_MOD $2 h1:" "$d/app/go.sum"; then
		out="go.sum lacks $GO_MOD $2"
		rc=1
	fi
	rm -rf "$d"
	return "$rc"
}

for feed in $GO_FEEDS; do
	if build "$feed" "$GO_VER"; then
		res PASS "go build with $GO_MOD@$GO_VER from $feed" "go.sum verified against the checksum database"
	else
		res FAIL "go build with $GO_MOD@$GO_VER from $feed" "$(printf '%s' "$out" | tail -c 300)"
	fi
done
if build sandbox "$GO_BLOCKED_VER"; then
	res FAIL "go build with $GO_MOD@$GO_BLOCKED_VER (not approved) is refused" "built"
elif printf '%s' "$out" | grep -q 'not approved in this feed'; then
	res PASS "go build with $GO_MOD@$GO_BLOCKED_VER (not approved) is refused" "404 names the request URL"
else
	res FAIL "go build with $GO_MOD@$GO_BLOCKED_VER (not approved) is refused" "$(printf '%s' "$out" | tail -c 300)"
fi
