#!/usr/bin/env bash
# make local-reset: delete every container, volume and network of the local stack plus deploy/local/.state.
. "$(dirname "$0")/lib.sh"

if [ "${YES:-}" != 1 ]; then
	printf 'This deletes the local Yardlock database, blobs, CA and secrets (%s). Type "reset" to continue: ' "$STATE_DIR"
	read -r answer
	[ "$answer" = reset ] || { echo "aborted"; exit 1; }
fi
dc --profile tools down --volumes --remove-orphans
docker volume rm "$SECRETS_VOLUME" >/dev/null 2>&1 || true
rm -rf "$STATE_DIR"
log "local stack removed (images kept: yardlock:local, yardlock-scanner:local, yardlock-devidp:local, yardlock-clients:local)"
