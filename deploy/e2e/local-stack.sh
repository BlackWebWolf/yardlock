#!/usr/bin/env bash
# A second local stack for the e2e suite, next to (never instead of) the main one: own compose project, state
# directory, port and image tag, plus the e2e-strict provider (test IdP requiring a group) for "Waiting for access".
#   deploy/e2e/local-stack.sh up      build from this checkout, start, wait for /readyz
#   deploy/e2e/local-stack.sh test    run deploy/e2e/run.sh against it (YARDLOCK_E2E_CLEANUP=1 to revoke afterwards)
#   deploy/e2e/local-stack.sh down    stop and delete this stack's containers, volumes and state
# The trivy/osv DBs are copied read-only from the main stack's scan volume when it has them (no 2 GB download).
set -euo pipefail
E2E_DIR=$(cd "$(dirname "$0")" && pwd)
export YARDLOCK_LOCAL_PROJECT=${YARDLOCK_E2E_PROJECT:-yl-e2e}
export YARDLOCK_LOCAL_PORT=${YARDLOCK_E2E_PORT:-9443}
export YARDLOCK_LOCAL_TAG=${YARDLOCK_E2E_TAG:-e2e}
export YARDLOCK_LOCAL_STATE_DIR=${YARDLOCK_E2E_STATE_DIR:-$E2E_DIR/.state/local-stack}
export YARDLOCK_LOCAL_HOST=${YARDLOCK_E2E_HOST:-yardlock.localhost}
MAIN_SCAN_VOLUME=${YARDLOCK_E2E_SEED_VOLUME:-yardlock-local_scan_tmp}
# shellcheck source=../local/lib.sh
. "$E2E_DIR/../local/lib.sh"

seed_vuln_db() {
	local vol="${PROJECT}_scan_tmp"
	[ -e "$STATE_DIR/vuln-db.trivy-osv" ] && return 0
	docker volume inspect "$MAIN_SCAN_VOLUME" >/dev/null 2>&1 || return 0
	docker volume inspect "$vol" >/dev/null 2>&1 ||
		docker volume create --label com.docker.compose.project="$PROJECT" --label com.docker.compose.volume=scan_tmp "$vol" >/dev/null
	log "copying the trivy/osv databases from $MAIN_SCAN_VOLUME (read-only) into $vol"
	docker run --rm --network none --user 0:0 -v "$MAIN_SCAN_VOLUME:/src:ro" -v "$vol:/dst" --entrypoint /bin/sh "$UTIL_IMAGE" \
		-c 'test -s /src/vuln/db/trivy.db && rm -rf /dst/vuln && cp -a /src/vuln /dst/vuln && chown -R 65532:65532 /dst' &&
		touch "$STATE_DIR/vuln-db.trivy-osv"
}

strict_provider() {
	install -d -m 0755 "$STATE_DIR/auth"
	tar -xOf "$STATE_DIR/secrets.tar" gateway/oidc-client-secret >"$STATE_DIR/auth/devidp-client-secret"
	cat >"$STATE_DIR/auth/providers.yaml" <<EOF
providers:
  - id: e2e-strict
    name: Test IdP (group required)
    kind: oidc
    issuer: $PUBLIC_URL/idp
    client_id: yardlock-local
    client_secret_file: /etc/yardlock/auth/devidp-client-secret
    require_group: true
EOF
	chmod 0644 "$STATE_DIR/auth/"*
	echo YARDLOCK_AUTH_PROVIDERS_FILE=/etc/yardlock/auth/providers.yaml >"$STATE_DIR/auth.env"
}

case "${1:-}" in
up)
	mkdir -p "$STATE_DIR"
	chmod 0700 "$STATE_DIR"
	install -d -m 0755 "$STATE_DIR/auth" # the gateway bind-mounts it; docker cannot create it under every path
	seed_vuln_db
	YARDLOCK_LOCAL_SKIP_HOST_CHECK=1 "$E2E_DIR/../local/up.sh"
	if [ ! -s "$STATE_DIR/auth.env" ]; then
		strict_provider
		dc up -d --wait gateway
	fi
	log "e2e stack ready: $PUBLIC_URL (state $STATE_DIR)"
	;;
down)
	dc --profile tools down --volumes --remove-orphans
	docker volume rm "$SECRETS_VOLUME" >/dev/null 2>&1 || true
	rm -rf "$STATE_DIR"
	;;
test)
	YARDLOCK_E2E_URL="$PUBLIC_URL" YARDLOCK_E2E_TARGET=local YARDLOCK_E2E_CA="$STATE_DIR/ca.crt" exec "$E2E_DIR/run.sh"
	;;
*)
	echo "usage: $0 up|test|down" >&2
	exit 2
	;;
esac
