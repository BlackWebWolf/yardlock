#!/usr/bin/env bash
# make local-up / make try: build (or pull released) images, generate secrets, start the stack and wait until ready.
. "$(dirname "$0")/lib.sh"

case "$(docker info --format '{{.Architecture}}')" in
aarch64 | arm64) arch=arm64 ;;
x86_64 | amd64) arch=amd64 ;;
*) echo "unsupported docker architecture" >&2; exit 1 ;;
esac

check_host_resolution
mkdir -p "$STATE_DIR"
chmod 0700 "$STATE_DIR"
# The gateway bind-mounts auth/ (optional sign-in providers). Create it here: when Docker creates a missing bind
# source itself, it chowns it, which fails on colima/virtiofs and stops the first `make try` on a fresh clone.
mkdir -p "$STATE_DIR/auth"
echo "$LOCAL_HOST" >"$STATE_DIR/hostname"
echo "$PUBLIC_PORT" >"$STATE_DIR/public_port"
log "host name: $LOCAL_HOST (listening on 127.0.0.1:$LOCAL_PORT, public URL $PUBLIC_URL, project $PROJECT)"

echo "$PROFILE" >"$STATE_DIR/profile"
echo "$IMAGES" >"$STATE_DIR/images"
log "profile: $PROFILE (checks $YARDLOCK_LOCAL_SCANNERS, policy ${YARDLOCK_LOCAL_POLICY#"$REPO_DIR"/}, feeds ${YARDLOCK_LOCAL_FEEDS#"$REPO_DIR"/}), images: $IMAGES"

if [ "$IMAGES" = release ]; then
	echo "$RELEASE_VERSION" >"$STATE_DIR/version"
	log "pulling $RELEASE_REGISTRY/yardlock{,-scanner,-devidp}:$RELEASE_VERSION (linux/$arch)"
	for n in yardlock yardlock-scanner yardlock-devidp; do
		docker pull -q --platform "linux/$arch" "$RELEASE_REGISTRY/$n:$RELEASE_VERSION" >/dev/null
		docker tag "$RELEASE_REGISTRY/$n:$RELEASE_VERSION" "$n:$TAG"
	done
	if [ "${SKIP_BUILD:-}" != 1 ]; then
		log "building yardlock-clients:$TAG"
		dc build clients
	fi
elif [ "${SKIP_BUILD:-}" != 1 ]; then
	log "building yardlock:$TAG and yardlock-scanner:$TAG (linux/$arch)"
	for t in gateway:yardlock scanner:yardlock-scanner; do
		docker buildx build --platform "linux/$arch" --target "${t%%:*}" --build-arg VERSION=local --load \
			-t "${t#*:}:$TAG" "$REPO_DIR"
	done
	log "building yardlock-devidp:$TAG and yardlock-clients:$TAG"
	dc build devidp clients
fi

"$LOCAL_DIR/init.sh" secrets
# The clients container gets the yardlock CLI of the same image (a static binary), through the secrets volume
# (subpath cli) rather than a bind mount, so it works wherever the state directory lives. After `init.sh secrets`,
# which replaces the volume's directories when secrets change. The directory itself is kept (only the binary is
# replaced): a clients container still running from an earlier start has it mounted, and a new directory would
# leave that container without the CLI.
cid=$(docker create "yardlock:$TAG")
docker cp "$cid:/usr/local/bin/yardlock" - | volsh 'set -e; mkdir -p /s/cli; chmod 0755 /s/cli; rm -f /s/cli/yardlock; tar -xf - -C /s/cli; chmod 0555 /s/cli /s/cli/yardlock'
docker rm -f "$cid" >/dev/null
# Reloaded secrets replace the volume's directories, which running containers still have mounted.
if [ -e "$STATE_DIR/.secrets-reloaded" ]; then
	log "secrets changed: stopping the stack (data is kept) so containers remount them"
	dc --profile tools down --remove-orphans
	rm -f "$STATE_DIR/.secrets-reloaded"
fi
log "starting postgres, seaweedfs, devidp, caddy"
dc up -d --wait postgres seaweedfs devidp caddy
"$LOCAL_DIR/init.sh" ca

# Vulnerability checks scan offline; `vuln-db update` refreshes the databases of the configured checks that have one
# (YARDLOCK_SCANNERS in the scan service), at most once a day (YARDLOCK_VULN_DB_REFRESH=1 forces it).
checks=$YARDLOCK_LOCAL_SCANNERS
stamp="$STATE_DIR/vuln-db.$(echo "$checks" | tr ',' '-')"
if [ "${YARDLOCK_VULN_DB_REFRESH:-}" = 1 ] || [ -z "$(find "$stamp" -mtime -1 2>/dev/null)" ]; then
	log "downloading the vulnerability databases of $checks into the scan cache"
	dc run --rm --no-deps -T scan vuln-db update
	touch "$stamp"
fi

log "starting migrate, gateway, workers, clients"
dc up -d --remove-orphans

for i in $(seq 1 90); do
	if hostcurl -fsS -o /dev/null "$PUBLIC_URL/readyz" 2>/dev/null; then
		log "ready: $PUBLIC_URL (CA: $STATE_DIR/ca.crt, passwords: $STATE_DIR/passwords)"
		dc ps --format 'table {{.Service}}\t{{.Status}}'
		cat <<EOF

Yardlock is running at $PUBLIC_URL
  Web UI:  sign in as alice (requests), bob (approves sandbox and staging) or carol (approves prod);
           passwords are in ${STATE_DIR#"$REPO_DIR"/}/passwords. The certificate comes from a local CA: accept the warning.
  Clients: make try-shell   (npm, terraform, crane and the yardlock CLI, already set up as alice)
EOF
		exit 0
	fi
	if [ "$i" = 90 ]; then
		dc ps -a
		dc logs --tail=40 gateway migrate
		echo "gateway did not become ready" >&2
		exit 1
	fi
	sleep 2
done
