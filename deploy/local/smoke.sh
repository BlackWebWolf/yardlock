#!/usr/bin/env bash
# make local-smoke: client flows inside the `clients` container, then audit anchor + verify against the anchors.
. "$(dirname "$0")/lib.sh"

out=$(mktemp)
trap 'rm -f "$out"' EXIT
rc=0
hostcurl -fsS -o /dev/null "$PUBLIC_URL/readyz" || { echo "stack not ready; run make local-up" >&2; exit 1; }
hostcurl -fsS "$PUBLIC_URL/auth/login" -o /dev/null -w '%{http_code} %{redirect_url}\n' | grep -q "^302 $PUBLIC_URL/idp/authorize" &&
	ui_login=PASS || { ui_login=FAIL; rc=1; }

dc exec -T -e "YARDLOCK_LOCAL_HOSTPORT=$PUBLIC_HOSTPORT" clients node /smoke/client.mjs >"$out" || rc=1

anchor=$(dc --profile tools run --rm -T audit audit anchor 2>&1) && anchor_ok=PASS || { anchor_ok=FAIL; rc=1; }
verify=$(dc --profile tools run --rm -T audit audit verify --anchors 2>&1) && verify_ok=PASS || { verify_ok=FAIL; rc=1; }

{
	printf '\n%-6s %-62s %s\n' RESULT STEP DETAIL
	printf '%-6s %-62s %s\n' "$ui_login" "UI login redirects to the dev IdP" "/auth/login -> /idp/authorize"
	if [ -s "$out" ]; then
		node_json=$(cat "$out")
		python3 -c '
import json, sys
for r in json.loads(sys.argv[1]):
    print("%-6s %-62s %s" % ("PASS" if r["ok"] else "FAIL", r["step"][:62], r["detail"].replace("\n", " ")[:120]))
' "$node_json"
	else
		printf '%-6s %-62s %s\n' FAIL "client flows" "no result (see output above)"
	fi
	printf '%-6s %-62s %s\n' "$anchor_ok" "audit anchor" "$(echo "$anchor" | tail -1 | cut -c1-120)"
	printf '%-6s %-62s %s\n' "$verify_ok" "audit verify --anchors" "$(echo "$verify" | tail -1 | cut -c1-120)"
}
if [ "$rc" = 0 ]; then echo "local smoke: PASS"; else echo "local smoke: FAIL"; fi
exit "$rc"
