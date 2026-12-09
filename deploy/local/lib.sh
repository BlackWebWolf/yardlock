# Sourced by the deploy/local scripts.
set -euo pipefail

LOCAL_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
REPO_DIR=$(cd "$LOCAL_DIR/../.." && pwd)
STATE_DIR="$LOCAL_DIR/.state"
PROJECT=yardlock-local
SECRETS_VOLUME="${PROJECT}_secrets"
PUBLIC_URL=https://yardlock.localhost:8443
# Utility image for volume chores: already pinned for the database, so nothing extra is pulled.
UTIL_IMAGE=postgres:16-alpine@sha256:a0aa83bb6b608d6d3471e79745b6be0fd25f09d1ae6a2ad87bb4b0074816ffbf

if [ -z "${DOCKER_HOST:-}" ] && [ -S "$HOME/.colima/default/docker.sock" ]; then
	export DOCKER_HOST="unix://$HOME/.colima/default/docker.sock"
fi

dc() { docker compose -f "$LOCAL_DIR/compose.yaml" "$@"; }

log() { printf '==> %s\n' "$*" >&2; }

# curl from the Mac against the stack, trusting only the local CA.
hostcurl() { curl --cacert "$STATE_DIR/ca.crt" --resolve yardlock.localhost:8443:127.0.0.1 "$@"; }

ensure_secrets_volume() {
	if ! docker volume inspect "$SECRETS_VOLUME" >/dev/null 2>&1; then
		docker volume create --label com.docker.compose.project="$PROJECT" --label com.docker.compose.volume=secrets \
			"$SECRETS_VOLUME" >/dev/null
	fi
}

# volsh runs a root shell script against the secrets volume (mounted at /s), stdin passed through.
volsh() {
	docker run --rm -i --network none --user 0:0 -v "$SECRETS_VOLUME:/s" --entrypoint /bin/sh "$UTIL_IMAGE" -c "$1"
}
