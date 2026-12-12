#!/usr/bin/env bash
# make local-up: build native-arch images, generate secrets, start the stack and wait until it is ready.
. "$(dirname "$0")/lib.sh"

case "$(docker info --format '{{.Architecture}}')" in
aarch64 | arm64) arch=arm64 ;;
x86_64 | amd64) arch=amd64 ;;
*) echo "unsupported docker architecture" >&2; exit 1 ;;
esac

check_host_resolution
mkdir -p "$STATE_DIR"
chmod 0700 "$STATE_DIR"
echo "$LOCAL_HOST" >"$STATE_DIR/hostname"
echo "$PUBLIC_PORT" >"$STATE_DIR/public_port"
log "host name: $LOCAL_HOST (listening on 127.0.0.1:$LOCAL_PORT, public URL $PUBLIC_URL, project $PROJECT)"

if [ "${SKIP_BUILD:-}" != 1 ]; then
	log "building yardlock:$TAG and yardlock-scanner:$TAG (linux/$arch)"
	for t in gateway:yardlock scanner:yardlock-scanner; do
		docker buildx build --platform "linux/$arch" --target "${t%%:*}" --build-arg VERSION=local --load \
			-t "${t#*:}:$TAG" "$REPO_DIR"
	done
	log "building yardlock-devidp:$TAG and yardlock-clients:$TAG"
	dc build devidp clients
fi

"$LOCAL_DIR/init.sh" secrets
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
checks=${YARDLOCK_LOCAL_SCANNERS:-integrity,npm-heuristics,eol,trivy,osv}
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
