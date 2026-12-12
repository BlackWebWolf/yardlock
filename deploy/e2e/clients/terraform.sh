#!/bin/sh
# terraform init through the Yardlock provider mirror and module registry. Env: E2E_HOST, ALICE_TOKEN, TF_PKG (ns/type),
# TF_VER, TF_FEEDS, TFMOD_PKG (ns/name/system; empty skips modules), TFMOD_VER, TFMOD_BLOCKED_VER, TFMOD_FEEDS.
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

# Modules: the CLI host block points the default registry's modules.v1 at the feed, so sources stay public addresses.
[ -n "${TFMOD_PKG:-}" ] || exit 0
mod_init() {
	cat >"$1/cli.tfrc" <<EOF
host "registry.terraform.io" {
  services = { "modules.v1" = "$B/$2/terraform-module/v1/" }
}
credentials "registry.terraform.io" { token = "$ALICE_TOKEN" }
EOF
	chmod 600 "$1/cli.tfrc"
	printf 'module "m" {\n  source  = "%s"\n  version = "%s"\n}\n' "$TFMOD_PKG" "$3" >"$1/main.tf"
	(cd "$1" && TF_CLI_CONFIG_FILE="$1/cli.tfrc" TF_IN_AUTOMATION=1 CHECKPOINT_DISABLE=1 TF_DATA_DIR="$1/.terraform" \
		terraform init -input=false -no-color -backend=false 2>&1)
}
for feed in $TFMOD_FEEDS; do
	d=$(mktemp -d)
	if out=$(mod_init "$d" "$feed" "$TFMOD_VER") && ls "$d"/.terraform/modules/m/*/*.tf >/dev/null 2>&1; then
		res PASS "terraform init module $TFMOD_PKG $TFMOD_VER via $feed" "module unpacked from the Yardlock archive URL"
	else
		res FAIL "terraform init module $TFMOD_PKG $TFMOD_VER via $feed" "$(printf '%s' "$out" | tail -c 300)"
	fi
	rm -rf "$d"
done
d=$(mktemp -d)
if out=$(mod_init "$d" sandbox "$TFMOD_BLOCKED_VER"); then
	res FAIL "terraform init refuses unapproved module $TFMOD_PKG $TFMOD_BLOCKED_VER" "init succeeded"
else
	res PASS "terraform init refuses unapproved module $TFMOD_PKG $TFMOD_BLOCKED_VER" "$(printf '%s' "$out" | grep -m1 -i 'version' | cut -c1-200)"
fi
rm -rf "$d"
