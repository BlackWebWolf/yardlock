# Sourced by the deploy/local scripts.
set -euo pipefail

LOCAL_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
REPO_DIR=$(cd "$LOCAL_DIR/../.." && pwd)
STATE_DIR="${YARDLOCK_LOCAL_STATE_DIR:-$LOCAL_DIR/.state}"
PROJECT="${YARDLOCK_LOCAL_PROJECT:-yardlock-local}"
# Image tag; a second stack (tests) sets its own so it does not replace the main stack's :local images.
TAG="${YARDLOCK_LOCAL_TAG:-local}"
case "$TAG" in *[!a-z0-9._-]* | "") echo "invalid YARDLOCK_LOCAL_TAG: $TAG" >&2; exit 1 ;; esac
SECRETS_VOLUME="${PROJECT}_secrets"
# Host name and public port are chosen once (env, else the saved choice, else the default) and saved in .state/.
# LOCAL_PORT is what Caddy listens on and the Mac publishes; PUBLIC_PORT is the port in the URLs clients use
# (443 behind a tunnel, which leaves it out of the URL).
saved() { [ -s "$STATE_DIR/$1" ] && cat "$STATE_DIR/$1" || true; }
LOCAL_PORT="${YARDLOCK_LOCAL_PORT:-8443}"
LOCAL_HOST="${YARDLOCK_LOCAL_HOST:-$(saved hostname)}"
LOCAL_HOST="${LOCAL_HOST:-yardlock.localhost}"
PUBLIC_PORT="${YARDLOCK_LOCAL_PUBLIC_PORT:-$(saved public_port)}"
PUBLIC_PORT="${PUBLIC_PORT:-$LOCAL_PORT}"
case "$LOCAL_HOST" in
*[!a-z0-9.-]* | .* | *. | *..* | "") echo "invalid YARDLOCK_LOCAL_HOST: $LOCAL_HOST (lowercase DNS name expected)" >&2; exit 1 ;;
esac
case "$PUBLIC_PORT$LOCAL_PORT" in *[!0-9]*) echo "ports must be numbers" >&2; exit 1 ;; esac
# Profile `full` runs every check (vulnerability databases, about 2.2 GB) with examples/policy/standard.yaml; `try`
# (make try) runs the lite check set with examples/policy/try.yaml, so the first start downloads no databases.
# Images come from a local build (`build`) or the published release (`release`). Both choices are saved like the host.
PROFILE="${YARDLOCK_LOCAL_PROFILE:-$(saved profile)}"
PROFILE="${PROFILE:-full}"
IMAGES="${YARDLOCK_LOCAL_IMAGES:-$(saved images)}"
IMAGES="${IMAGES:-build}"
RELEASE_REGISTRY="${YARDLOCK_LOCAL_REGISTRY:-ghcr.io/blackwebwolf}"
RELEASE_VERSION="${YARDLOCK_LOCAL_VERSION:-$(saved version)}"
RELEASE_VERSION="${RELEASE_VERSION:-$(git -C "$REPO_DIR" describe --tags --abbrev=0 --match 'v*' 2>/dev/null || echo v0.1.0)}"
case "$PROFILE" in
full) DEFAULT_SCANNERS=integrity,npm-heuristics,eol,trivy,osv,trivy-config,helm-images POLICY_FILE="$REPO_DIR/examples/policy/standard.yaml" ;;
try) DEFAULT_SCANNERS=integrity,npm-heuristics,eol POLICY_FILE="$REPO_DIR/examples/policy/try.yaml" ;;
*) echo "invalid YARDLOCK_LOCAL_PROFILE: $PROFILE (full or try)" >&2; exit 1 ;;
esac
case "$IMAGES" in build | release) ;; *) echo "invalid YARDLOCK_LOCAL_IMAGES: $IMAGES (build or release)" >&2; exit 1 ;; esac
# YARDLOCK_LOCAL_POLICY and YARDLOCK_LOCAL_FEEDS replace the policy and feeds files for this run (not saved).
abspath() { case "$1" in /*) echo "$1" ;; *) echo "$PWD/$1" ;; esac; }
POLICY_FILE=$(abspath "${YARDLOCK_LOCAL_POLICY:-$POLICY_FILE}")
FEEDS_FILE=$(abspath "${YARDLOCK_LOCAL_FEEDS:-$LOCAL_DIR/feeds.yaml}")
for f in "$POLICY_FILE" "$FEEDS_FILE"; do
	[ -f "$f" ] || { echo "no such file: $f" >&2; exit 1; }
done
export YARDLOCK_LOCAL_SCANNERS="${YARDLOCK_LOCAL_SCANNERS:-$DEFAULT_SCANNERS}" YARDLOCK_LOCAL_POLICY="$POLICY_FILE" \
	YARDLOCK_LOCAL_FEEDS="$FEEDS_FILE"
if [ "$PUBLIC_PORT" = 443 ]; then PUBLIC_HOSTPORT="$LOCAL_HOST"; else PUBLIC_HOSTPORT="$LOCAL_HOST:$PUBLIC_PORT"; fi
PUBLIC_URL="https://$PUBLIC_HOSTPORT"
# Caddy answers on the public port too (containers reach it by name), plus the published one when they differ.
CADDY_SITE="https://$PUBLIC_HOSTPORT"
CADDY_S3_SITE="https://s3.$PUBLIC_HOSTPORT"
if [ "$PUBLIC_PORT" != "$LOCAL_PORT" ]; then
	CADDY_SITE="$CADDY_SITE, https://$LOCAL_HOST:$LOCAL_PORT"
	CADDY_S3_SITE="$CADDY_S3_SITE, https://s3.$LOCAL_HOST:$LOCAL_PORT"
fi
export YARDLOCK_LOCAL_HOST="$LOCAL_HOST" YARDLOCK_LOCAL_PORT="$LOCAL_PORT" YARDLOCK_LOCAL_PUBLIC_PORT="$PUBLIC_PORT" \
	YARDLOCK_PUBLIC_HOSTPORT="$PUBLIC_HOSTPORT" YARDLOCK_CADDY_SITE="$CADDY_SITE" YARDLOCK_CADDY_S3_SITE="$CADDY_S3_SITE" YARDLOCK_LOCAL_PROJECT="$PROJECT" \
	YARDLOCK_LOCAL_STATE_DIR="$STATE_DIR" YARDLOCK_LOCAL_TAG="$TAG"
# Utility image for volume chores: already pinned for the database, so nothing extra is pulled.
UTIL_IMAGE=postgres:16-alpine@sha256:a0aa83bb6b608d6d3471e79745b6be0fd25f09d1ae6a2ad87bb4b0074816ffbf

if [ -z "${DOCKER_HOST:-}" ] && [ -S "$HOME/.colima/default/docker.sock" ]; then
	export DOCKER_HOST="unix://$HOME/.colima/default/docker.sock"
fi

dc() {
	local files=(-f "$LOCAL_DIR/compose.yaml")
	[ -f "$STATE_DIR/checks.yaml" ] && files+=(-f "$LOCAL_DIR/compose.checks.yaml")
	[ -f "$STATE_DIR/sinks.json" ] && files+=(-f "$LOCAL_DIR/compose.sinks.yaml")
	docker compose -p "$PROJECT" "${files[@]}" "$@"
}

log() { printf '==> %s\n' "$*" >&2; }

# curl from the Mac against the stack, trusting only the local CA.
hostcurl() {
	curl --cacert "$STATE_DIR/ca.crt" --connect-to "$LOCAL_HOST:$PUBLIC_PORT:127.0.0.1:$LOCAL_PORT" \
		--connect-to "s3.$LOCAL_HOST:$PUBLIC_PORT:127.0.0.1:$LOCAL_PORT" "$@"
}

# check_host_resolution: the browser and docker daemon resolve the name through /etc/hosts; never edited here.
check_host_resolution() {
	[ "${YARDLOCK_LOCAL_SKIP_HOST_CHECK:-}" = 1 ] && return 0
	local n
	for n in "$LOCAL_HOST" "s3.$LOCAL_HOST"; do
		if ! dscacheutil -q host -a name "$n" 2>/dev/null | grep -q '^ip_address: 127\.0\.0\.1$' &&
			! getent hosts "$n" 2>/dev/null | grep -q '^127\.0\.0\.1 '; then
			{
				echo "$n does not resolve to 127.0.0.1 on this machine. Add this line to /etc/hosts and run again:"
				echo
				echo "127.0.0.1 $LOCAL_HOST s3.$LOCAL_HOST"
				echo
				echo "(YARDLOCK_LOCAL_SKIP_HOST_CHECK=1 skips this check, e.g. in CI.)"
			} >&2
			exit 1
		fi
	done
}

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
