#!/usr/bin/env bash
# make local-up: build native-arch images, generate secrets, start the stack and wait until it is ready.
. "$(dirname "$0")/lib.sh"

case "$(docker info --format '{{.Architecture}}')" in
aarch64 | arm64) arch=arm64 ;;
x86_64 | amd64) arch=amd64 ;;
*) echo "unsupported docker architecture" >&2; exit 1 ;;
esac

if [ "${SKIP_BUILD:-}" != 1 ]; then
	log "building yardlock:local and yardlock-scanner:local (linux/$arch)"
	for t in gateway:yardlock scanner:yardlock-scanner; do
		docker buildx build --platform "linux/$arch" --target "${t%%:*}" --build-arg VERSION=local --load \
			-t "${t#*:}:local" "$REPO_DIR"
	done
	log "building yardlock-devidp:local and yardlock-clients:local"
	dc build devidp clients
fi

"$LOCAL_DIR/init.sh" secrets
log "starting postgres, seaweedfs, devidp, caddy"
dc up -d --wait postgres seaweedfs devidp caddy
"$LOCAL_DIR/init.sh" ca

# trivy/osv scan offline; refresh their databases at most once a day (YARDLOCK_VULN_DB_REFRESH=1 forces it).
dbs=$(echo "${YARDLOCK_LOCAL_SCANNERS:-integrity,npm-heuristics,trivy,osv}" | tr ',' '\n' | grep -xE 'trivy|osv' | paste -sd, - || true)
stamp="$STATE_DIR/vuln-db.$(echo "$dbs" | tr ',' '-')"
if [ -n "$dbs" ] && { [ "${YARDLOCK_VULN_DB_REFRESH:-}" = 1 ] || [ -z "$(find "$stamp" -mtime -1 2>/dev/null)" ]; }; then
	log "downloading the $dbs vulnerability databases into the scan cache"
	dc run --rm --no-deps -T scan vuln-db update --scanners "$dbs"
	touch "$stamp"
fi

log "starting migrate, gateway, workers, clients"
dc up -d --remove-orphans

for i in $(seq 1 90); do
	if hostcurl -fsS -o /dev/null "$PUBLIC_URL/readyz" 2>/dev/null; then
		log "ready: $PUBLIC_URL (CA: deploy/local/.state/ca.crt, passwords: deploy/local/.state/passwords)"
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
