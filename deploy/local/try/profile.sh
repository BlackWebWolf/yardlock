# Sourced by interactive shells in the clients container ($ENV): npm, terraform, crane and the yardlock CLI set up
# for one user and feed (YARDLOCK_TRY_USER, default alice; YARDLOCK_TRY_FEED, default sandbox). Home is a tmpfs,
# so this runs on every new shell; files that exist are left alone.
if [ -z "${YARDLOCK_TRY_READY:-}" ]; then
	export YARDLOCK_TRY_READY=1
	_user=${YARDLOCK_TRY_USER:-alice}
	_feed=${YARDLOCK_TRY_FEED:-sandbox}
	_host=${YARDLOCK_LOCAL_HOSTPORT:?}
	_var=$(echo "$_user" | tr '[:lower:]' '[:upper:]')_TOKEN
	_token=$(sed -n "s/^${_var}=//p" /run/secrets/yardlock/tokens.env)
	export YARDLOCK_URL="https://$_host" YARDLOCK_TOKEN="$_token"

	mkdir -p "$HOME/try" && cd "$HOME/try" || return
	[ -f package.json ] || echo '{"name": "try", "version": "1.0.0", "private": true}' >package.json
	[ -f "$HOME/.npmrc" ] || printf 'registry=https://%s/%s/npm/\n//%s/%s/npm/:_authToken=%s\nprefer-online=true\n' \
		"$_host" "$_feed" "$_host" "$_feed" "$_token" >"$HOME/.npmrc"
	[ -f "$HOME/.terraformrc" ] || cat >"$HOME/.terraformrc" <<EOF
provider_installation {
  network_mirror { url = "https://$_host/$_feed/terraform/providers/" }
  direct         { exclude = ["*/*"] }
}
credentials "$_host" { token = "$_token" }
EOF
	[ -f main.tf ] || cat >main.tf <<'EOF'
terraform {
  required_providers {
    null = { source = "hashicorp/null", version = "3.2.4" }
  }
}
EOF
	crane auth login "$_host" -u "$_user" -p "$_token" >/dev/null 2>&1 || true

	_arch=$(uname -m | sed 's/aarch64/arm64/;s/x86_64/amd64/')
	cat <<EOF

  Yardlock try-out shell: you are $_user, using feed '$_feed' at https://$_host
  Nothing reaches this container except through Yardlock.

  1. npm install is-number@7.0.0
       refused: no version is approved yet (the error has a link to request it)
  2. yardlock request pkg npm is-number 7.0.0 --target $_feed --reason "trying Yardlock"
  3. yardlock status <request id>
       fetched, pinned by digest, checked, then auto-approved by the sandbox policy
  4. npm install is-number@7.0.0
       installs

  The same for Terraform, images and raw tools (all refused until requested):
     terraform init          main.tf asks for hashicorp/null 3.2.4
     yardlock request pkg terraform hashicorp/null 3.2.4 --target $_feed --reason "trying Yardlock"
     crane manifest $_host/$_feed/library/hello-world:latest
     yardlock request pkg oci docker.io/library/hello-world latest --target $_feed --reason "trying Yardlock"
     yardlock request pkg raw jqlang/jq 1.7.1 --target $_feed --reason "trying Yardlock"
     wget -q --header "Authorization: Bearer \$YARDLOCK_TOKEN" -O jq https://$_host/$_feed/raw/jqlang/jq/1.7.1/jq-linux-$_arch
     sha256sum jq            the same bytes as the publisher's sha256sum.txt

  A request with --target prod goes sandbox > staging > prod: policy decides sandbox, then
  approve staging as bob and prod as carol in the web UI, https://$_host

EOF
	unset _user _feed _host _var _token _arch
fi
