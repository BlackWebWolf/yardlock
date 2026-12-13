#!/usr/bin/env bash
# init.sh secrets: generate the local secrets once (deploy/local/.state, 0600) and load them into the secrets volume.
# init.sh ca:      export Caddy's root certificate to .state/ca.crt and give it to the containers.
# Secret values are never printed.
. "$(dirname "$0")/lib.sh"
umask 077

# The IdP issuer and redirect URI live in the generated secrets; a changed host or port rewrites only those
# (database passwords, keys and tokens stay), and the secrets volume reloads because the archive changed.
retarget_idp() {
	local old tmp
	old=$(tar -xOf "$STATE_DIR/secrets.tar" devidp/config.json | sed -n 's#.*"issuer": "\(https://[^"]*\)/idp".*#\1#p')
	[ -n "$old" ] && [ "$old" != "$PUBLIC_URL" ] || return 0
	log "public URL changed ($old -> $PUBLIC_URL): rewriting the dev IdP issuer; existing sessions end"
	tmp=$(mktemp -d "$STATE_DIR/retarget.XXXXXX")
	tar -xf "$STATE_DIR/secrets.tar" -C "$tmp"
	sed "s#$old#$PUBLIC_URL#g" "$tmp/devidp/config.json" >"$tmp/devidp/config.json.new"
	mv "$tmp/devidp/config.json.new" "$tmp/devidp/config.json"
	# macOS tar adds ._* AppleDouble entries otherwise, and loading them into the volume fails.
	(cd "$tmp" && COPYFILE_DISABLE=1 tar -cf ../secrets.tar.tmp .)
	mv "$STATE_DIR/secrets.tar.tmp" "$STATE_DIR/secrets.tar"
	rm -rf "$tmp"
	touch "$STATE_DIR/.secrets-reloaded"
}

extract_host() {
	rm -rf "$STATE_DIR/host"
	tar -xf "$STATE_DIR/secrets.tar" -C "$STATE_DIR" host
	for f in passwords tokens.env public.env; do mv "$STATE_DIR/host/$f" "$STATE_DIR/$f"; done
	rmdir "$STATE_DIR/host"
}

users_sum() { shasum -a 256 "$LOCAL_DIR/users.json" | cut -d' ' -f1; }

# Users added to users.json after the secrets were generated get a password and an API token, and changed groups
# reach the IdP and the tokens; existing passwords and tokens are kept.
sync_users() {
	local sum
	sum=$(users_sum)
	[ "$(saved users.sum)" = "$sum" ] && return 0
	if ! docker run --rm -i --network none -e DEVIDP_USERS_JSON="$(cat "$LOCAL_DIR/users.json")" "yardlock-devidp:$TAG" \
		sync-users <"$STATE_DIR/secrets.tar" >"$STATE_DIR/secrets.tar.tmp"; then
		rm -f "$STATE_DIR/secrets.tar.tmp"
		log "users.json changed, but yardlock-devidp:$TAG cannot sync users (older image): rebuild it or run make local-reset"
		return 0
	fi
	if [ -s "$STATE_DIR/secrets.tar.tmp" ]; then
		log "users.json changed: adding new users and updating groups (existing passwords and tokens are kept)"
		mv "$STATE_DIR/secrets.tar.tmp" "$STATE_DIR/secrets.tar"
		extract_host
		touch "$STATE_DIR/.secrets-reloaded"
	else
		rm -f "$STATE_DIR/secrets.tar.tmp"
	fi
	echo "$sum" >"$STATE_DIR/users.sum"
}

secrets() {
	mkdir -p "$STATE_DIR"
	chmod 0700 "$STATE_DIR"
	if [ ! -s "$STATE_DIR/secrets.tar" ]; then
		if docker volume inspect "${PROJECT}_pgdata" >/dev/null 2>&1; then
			log "a database volume exists but $STATE_DIR has no secrets (stack created from another checkout?): run 'make local-reset' first"
			exit 1
		fi
		log "generating secrets into $STATE_DIR"
		sed "s#\"public_url\": \"[^\"]*\"#\"public_url\": \"$PUBLIC_URL\"#" "$LOCAL_DIR/users.json" |
			docker run --rm -i --network none "yardlock-devidp:$TAG" gen-secrets >"$STATE_DIR/secrets.tar.tmp"
		mv "$STATE_DIR/secrets.tar.tmp" "$STATE_DIR/secrets.tar"
		extract_host
		users_sum >"$STATE_DIR/users.sum"
	fi
	sync_users
	retarget_idp
	# The scan key reaches the worker as an env var, never as a file its checks could read.
	printf 'YARDLOCK_SCAN_KEY=%s\n' "$(tar -xOf "$STATE_DIR/secrets.tar" scan/scan.key)" >"$STATE_DIR/scan.env"
	chmod 0600 "$STATE_DIR"/secrets.tar "$STATE_DIR"/passwords "$STATE_DIR"/tokens.env "$STATE_DIR"/public.env "$STATE_DIR"/scan.env
	ensure_secrets_volume
	# The suffix changes whenever the volume layout does, so existing volumes reload once.
	sum="$(shasum -a 256 "$STATE_DIR/secrets.tar" | cut -d' ' -f1) layout-2"
	if [ "$(volsh 'cat /s/.loaded 2>/dev/null || true' </dev/null)" = "$sum" ]; then
		return 0
	fi
	log "loading secrets into volume $SECRETS_VOLUME"
	volsh '
		set -e
		rm -f /s/.loaded
		find /s -mindepth 1 -maxdepth 1 ! -name ca -exec rm -rf {} +
		tar -xf - -C /s
		rm -rf /s/host /s/scan/scan.key
		mkdir -p /s/ca
		chown -R 70:70 /s/postgres
		chown -R 65532:65532 /s/migrate /s/gateway /s/jobs /s/scan /s/audit /s/devidp
		chown -R 1000:1000 /s/clients
		chown -R 1000:1000 /s/seaweed
		for d in /s/*; do [ "$d" = /s/ca ] && continue; chmod 0500 "$d"; find "$d" -type f -exec chmod 0400 {} +; done
		chmod 0755 /s
		chmod 0555 /s/ca
	' <"$STATE_DIR/secrets.tar"
	echo "$sum" | volsh 'cat >/s/.loaded'
}

ca() {
	log "exporting the Caddy root certificate"
	dc exec -T caddy cat /data/caddy/pki/authorities/local/root.crt >"$STATE_DIR/ca.crt.tmp"
	grep -q 'BEGIN CERTIFICATE' "$STATE_DIR/ca.crt.tmp"
	mv "$STATE_DIR/ca.crt.tmp" "$STATE_DIR/ca.crt"
	chmod 0644 "$STATE_DIR/ca.crt"
	volsh 'set -e; mkdir -p /s/ca; cat >/s/ca/ca.crt.tmp; chmod 0444 /s/ca/ca.crt.tmp; mv /s/ca/ca.crt.tmp /s/ca/ca.crt' <"$STATE_DIR/ca.crt"
}

case "${1:-}" in
secrets) secrets ;;
ca) ca ;;
*)
	echo "usage: $0 secrets|ca" >&2
	exit 2
	;;
esac
