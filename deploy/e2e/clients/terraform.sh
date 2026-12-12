#!/bin/sh
# terraform init through the Yardlock provider mirror. Env: E2E_HOST, ALICE_TOKEN, TF_PKG (ns/type), TF_VER, TF_FEEDS.
set -u
B="https://$E2E_HOST"
res() { printf 'RESULT|%s|%s|%s\n' "$1" "$2" "$(printf '%s' "$3" | tr '\n|' '  ' | cut -c1-300)"; }
name=${TF_PKG#*/}

for feed in $TF_FEEDS; do
	d=$(mktemp -d)
	cat >"$d/cli.tfrc" <<EOF
provider_installation {
  network_mirror { url = "$B/$feed/terraform/providers/" }
  direct { exclude = ["*/*"] }
}
credentials "$E2E_HOST" { token = "$ALICE_TOKEN" }
EOF
	chmod 600 "$d/cli.tfrc"
	printf 'terraform {\n  required_providers {\n    %s = { source = "%s", version = "= %s" }\n  }\n}\n' "$name" "$TF_PKG" "$TF_VER" >"$d/main.tf"
	out=$(cd "$d" && TF_CLI_CONFIG_FILE="$d/cli.tfrc" TF_IN_AUTOMATION=1 CHECKPOINT_DISABLE=1 TF_DATA_DIR="$d/.terraform" \
		terraform init -input=false -no-color 2>&1)
	if [ $? = 0 ] && grep -q "version     = \"$TF_VER\"" "$d/.terraform.lock.hcl" && grep -q 'h1:' "$d/.terraform.lock.hcl"; then
		res PASS "terraform init $TF_PKG $TF_VER via $feed mirror" "lock file pins the version with h1:"
	else
		res FAIL "terraform init $TF_PKG $TF_VER via $feed mirror" "$(printf '%s' "$out" | tail -c 300)"
	fi
	rm -rf "$d"
done
