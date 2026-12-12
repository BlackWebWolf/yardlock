#!/usr/bin/env bash
# Target-specific steps of the e2e suite, called by suite.mjs (and run.sh for creds):
#   hook.sh creds DIR   write passwords + tokens.env of the test users into DIR
#   hook.sh clients     run clients/*.sh against the target; prints RESULT| lines
#   hook.sh anchor      sign the audit chain head (verifies the chain against earlier anchors first)
# E2E_TARGET=local: the compose stack of deploy/local (YARDLOCK_LOCAL_* select which one; clients run in its
# `clients` container). E2E_TARGET=k8s: kubectl against KUBECONFIG; clients run as a Job in namespace yardlock-e2e.
set -euo pipefail
E2E_DIR=$(cd "$(dirname "$0")" && pwd)
NS=${E2E_NAMESPACE:-yardlock}
CLIENT_ENV=(E2E_HOST ALICE_TOKEN NPM_PKG NPM_VER NPM_BLOCKED_VER NPM_FEEDS TF_PKG TF_VER TF_FEEDS OCI_REPO OCI_TAG OCI_DIGEST OCI_FEEDS OCI_BLOCKED)
# Same digests as the Dockerfile (node) and pinned tool versions (hack/tools.env: terraform 1.14.6).
NODE_IMAGE=node:22-alpine@sha256:4e5e4d771c83a7427bf92fa7706b43a3bb0e0374ff2583319a4af2e46e05e694
TERRAFORM_IMAGE=hashicorp/terraform:1.14.6@sha256:47767069b0be3969e5dfaf1c5b01030ce4510002dec43b68380ba7c0799c7f31
CRANE_IMAGE=gcr.io/go-containerregistry/crane:debug@sha256:e78770b31258a3846f878036d9c1f63fbe4c871f9f56990bf77fd95c013e3c1b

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
			k get secret yardlock-test-users -o "jsonpath={.data.${key//./\\.}}" | base64 -d >"$dir/$key"
		done
		;;
	esac
}

clients_local() {
	local args=() s
	for v in "${CLIENT_ENV[@]}"; do args+=(-e "$v=${!v}"); done
	for s in npm terraform crane; do
		dc exec -T "${args[@]}" clients sh -s <"$E2E_DIR/clients/$s.sh" || true
	done
}

clients_k8s() {
	local job="e2e-clients-$(date +%s)" ns=yardlock-e2e
	kubectl -n "$ns" create configmap "$job" --from-file="$E2E_DIR/clients/" >/dev/null
	local envs=""
	for v in "${CLIENT_ENV[@]}"; do
		[ "$v" = ALICE_TOKEN ] && continue
		envs+="            - {name: $v, value: \"${!v}\"}"$'\n'
	done
	printf '%s' "$ALICE_TOKEN" | kubectl -n "$ns" create secret generic "$job" --from-file=ALICE_TOKEN=/dev/stdin >/dev/null
	container() { # name image script
		cat <<EOF
        - name: $1
          image: $2
          command: ["sh", "/scripts/$3.sh"]
          env:
            - {name: HOME, value: /tmp}
            - {name: ALICE_TOKEN, valueFrom: {secretKeyRef: {name: $job, key: ALICE_TOKEN}}}
$envs          securityContext: {allowPrivilegeEscalation: false, readOnlyRootFilesystem: true, runAsNonRoot: true, runAsUser: 1000, capabilities: {drop: [ALL]}, seccompProfile: {type: RuntimeDefault}}
          resources: {requests: {cpu: 100m, memory: 128Mi}, limits: {memory: 512Mi}}
          volumeMounts: [{name: scripts, mountPath: /scripts}, {name: tmp, mountPath: /tmp}]
EOF
	}
	kubectl -n "$ns" apply -f - >/dev/null <<EOF
apiVersion: batch/v1
kind: Job
metadata: {name: $job}
spec:
  backoffLimit: 0
  activeDeadlineSeconds: 900
  ttlSecondsAfterFinished: 3600
  template:
    spec:
      restartPolicy: Never
      automountServiceAccountToken: false
      enableServiceLinks: false
      containers:
$(container npm "$NODE_IMAGE" npm)
$(container terraform "$TERRAFORM_IMAGE" terraform)
$(container crane "$CRANE_IMAGE" crane)
      volumes:
        - {name: scripts, configMap: {name: $job}}
        - {name: tmp, emptyDir: {sizeLimit: 1Gi}}
EOF
	kubectl -n "$ns" wait --for=condition=complete --timeout=900s "job/$job" >/dev/null 2>&1 ||
		kubectl -n "$ns" wait --for=condition=failed --timeout=5s "job/$job" >/dev/null 2>&1 || true
	for c in npm terraform crane; do
		kubectl -n "$ns" logs "job/$job" -c "$c" 2>&1 || echo "RESULT|FAIL|clients $c|no logs"
	done
	kubectl -n "$ns" delete configmap,secret "$job" >/dev/null 2>&1 || true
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
		k create job --from=cronjob/yardlock-audit-anchor "$job" >/dev/null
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
