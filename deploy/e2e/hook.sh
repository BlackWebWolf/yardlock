#!/usr/bin/env bash
# Target-specific steps of the e2e suite, called by suite.mjs (and run.sh for creds):
#   hook.sh creds DIR   write passwords + tokens.env of the test users into DIR
#   hook.sh clients     run clients/*.sh against the target; prints RESULT| lines
#   hook.sh anchor      sign the audit chain head (verifies the chain against earlier anchors first)
# E2E_TARGET=local: the compose stack of deploy/local (YARDLOCK_LOCAL_* select which one; clients run in its
# `clients` container). E2E_TARGET=k8s: kubectl against KUBECONFIG; clients run as the Job of
# test/e2e-remote/clients-job.yaml in E2E_CLIENTS_NAMESPACE.
set -euo pipefail
E2E_DIR=$(cd "$(dirname "$0")" && pwd)
JOB_TEMPLATE=$E2E_DIR/../../test/e2e-remote/clients-job.yaml
NS=${E2E_NAMESPACE:-yardlock}
CLIENTS_NS=${E2E_CLIENTS_NAMESPACE:-yardlock-e2e}
USERS_SECRET=${E2E_USERS_SECRET:-yardlock-test-users}
FULLNAME=${E2E_RELEASE:-yardlock}
case "$FULLNAME" in *yardlock*) ;; *) FULLNAME="$FULLNAME-yardlock" ;; esac
CLIENT_ENV=(E2E_HOST ALICE_TOKEN NPM_PKG NPM_VER NPM_BLOCKED_VER NPM_FEEDS TF_PKG TF_VER TF_FEEDS TFMOD_PKG TFMOD_VER TFMOD_BLOCKED_VER TFMOD_FEEDS OCI_REPO OCI_TAG OCI_DIGEST OCI_FEEDS OCI_BLOCKED GO_MOD GO_PKG GO_VER GO_BLOCKED_VER GO_FEEDS HELM_PKG HELM_VER HELM_BLOCKED_VER HELM_FEEDS)

if [ "${E2E_TARGET:-}" = local ]; then
	# shellcheck source=../local/lib.sh
	. "$E2E_DIR/../local/lib.sh"
fi

k() { kubectl -n "$NS" "$@"; }

creds() {
	local dir=$1
	install -d -m 0700 "$dir"
	case "$E2E_TARGET" in
	local)
		install -m 0600 "$STATE_DIR/passwords" "$dir/passwords"
		install -m 0600 "$STATE_DIR/tokens.env" "$dir/tokens.env"
		;;
	k8s)
		umask 077
		for key in passwords tokens.env; do
			k get secret "$USERS_SECRET" -o "jsonpath={.data.${key//./\\.}}" | base64 -d >"$dir/$key"
		done
		;;
	esac
}

clients_local() {
	local args=() s
	for v in "${CLIENT_ENV[@]}"; do args+=(-e "$v=${!v}"); done
	for s in npm terraform crane go helm; do
		dc exec -T "${args[@]}" clients sh -s <"$E2E_DIR/clients/$s.sh" || true
	done
}

clients_k8s() {
	local job="e2e-clients-$(date +%s)" v
	local kc=(kubectl -n "$CLIENTS_NS")
	local files=(--from-file="$E2E_DIR/clients/")
	local envs=(--from-literal=HOME=/tmp)
	for v in "${CLIENT_ENV[@]}"; do
		[ "$v" = ALICE_TOKEN ] || envs+=(--from-literal="$v=${!v}")
	done
	if [ -n "${E2E_CA:-}" ]; then
		files+=(--from-file=ca.crt="$E2E_CA")
		envs+=(--from-literal=NODE_EXTRA_CA_CERTS=/scripts/ca.crt --from-literal=SSL_CERT_FILE=/scripts/ca.crt)
	fi
	"${kc[@]}" create configmap "$job" "${files[@]}" >/dev/null
	"${kc[@]}" create configmap "$job-env" "${envs[@]}" >/dev/null
	printf '%s' "$ALICE_TOKEN" | "${kc[@]}" create secret generic "$job" --from-file=ALICE_TOKEN=/dev/stdin >/dev/null
	sed "s/__NAME__/$job/g" "$JOB_TEMPLATE" | "${kc[@]}" apply -f - >/dev/null
	"${kc[@]}" wait --for=condition=complete --timeout=900s "job/$job" >/dev/null 2>&1 ||
		"${kc[@]}" wait --for=condition=failed --timeout=5s "job/$job" >/dev/null 2>&1 || true
	for c in npm terraform crane go helm; do
		"${kc[@]}" logs "job/$job" -c "$c" 2>&1 || echo "RESULT|FAIL|clients $c|no logs"
	done
	"${kc[@]}" delete configmap "$job" "$job-env" >/dev/null 2>&1 || true
	"${kc[@]}" delete secret "$job" >/dev/null 2>&1 || true
}

anchor() {
	case "$E2E_TARGET" in
	local)
		local out
		if out=$(dc --profile tools run --rm -T audit audit anchor 2>&1); then
			echo "RESULT|PASS|audit anchor|$(echo "$out" | tail -1 | cut -c1-200)"
		else
			echo "RESULT|FAIL|audit anchor|$(echo "$out" | tail -1 | cut -c1-200)"
		fi
		if out=$(dc --profile tools run --rm -T audit audit verify --anchors 2>&1); then
			echo "RESULT|PASS|audit verify --anchors|$(echo "$out" | tail -1 | cut -c1-200)"
		else
			echo "RESULT|FAIL|audit verify --anchors|$(echo "$out" | tail -1 | cut -c1-200)"
		fi
		;;
	k8s)
		local job="e2e-anchor-$(date +%s)"
		k create job --from="cronjob/$FULLNAME-audit-anchor" "$job" >/dev/null
		if k wait --for=condition=complete --timeout=300s "job/$job" >/dev/null 2>&1; then
			echo "RESULT|PASS|audit anchor (verifies the chain against stored anchors, then signs the head)|$(k logs "job/$job" 2>&1 | tail -1 | cut -c1-200)"
		else
			echo "RESULT|FAIL|audit anchor (verifies the chain against stored anchors, then signs the head)|$(k logs "job/$job" 2>&1 | tail -1 | cut -c1-200)"
		fi
		k delete job "$job" >/dev/null 2>&1 || true
		;;
	esac
}

case "${1:-}" in
creds) creds "$2" ;;
clients) if [ "$E2E_TARGET" = local ]; then clients_local; else clients_k8s; fi ;;
anchor) anchor ;;
*)
	echo "usage: $0 creds DIR | clients | anchor" >&2
	exit 2
	;;
esac
