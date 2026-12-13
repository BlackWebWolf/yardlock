#!/usr/bin/env bash
# Creates the Secrets and the policy ConfigMap the Helm chart expects, with the default names of
# deploy/helm/yardlock/values.yaml (docs/deploy/kubernetes.md#secrets). Generates every key and role password;
# prints no secret, only the two public keys that go into the values.
#
# Existing objects are kept, never overwritten: re-running is safe, and rotating a key is a separate step
# (docs/runbooks/key-rotation.md).
#
# Usage:
#   YARDLOCK_OWNER_DSN='postgres://owner:pw@db.example.internal:5432/yardlock?sslmode=require' \
#   YARDLOCK_OIDC_CLIENT_SECRET='...' \
#   hack/k8s-secrets.sh [--namespace yardlock] [--policy examples/policy/standard.yaml] [--role-prefix yardlock] [--dry-run]
#
# YARDLOCK_OWNER_DSN   schema owner (CREATEROLE, not superuser). The four role DSNs reuse its host, port, database
#                      and parameters with fresh passwords; `yardlock migrate` creates the roles with them.
# YARDLOCK_OIDC_CLIENT_SECRET  client secret of the default OIDC provider; without it yardlock-oidc is skipped.
# --role-prefix P      role names P_gateway, P_jobs, P_scan, P_audit (config.database.roles; default yardlock).
# --dry-run            print the kubectl commands instead of running them; needs no cluster.
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
NS=yardlock
POLICY=$ROOT/examples/policy/standard.yaml
PREFIX=yardlock
DRY=0

while [ $# -gt 0 ]; do
  case "$1" in
    -n|--namespace) NS=${2:?--namespace needs a value}; shift 2 ;;
    --policy) POLICY=${2:?--policy needs a value}; shift 2 ;;
    --role-prefix) PREFIX=${2:?--role-prefix needs a value}; shift 2 ;;
    --dry-run) DRY=1; shift ;;
    -h|--help) sed -n '2,18p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "unknown argument: $1 (see --help)" >&2; exit 2 ;;
  esac
done

[ -f "$POLICY" ] || { echo "policy file not found: $POLICY" >&2; exit 1; }
OWNER_DSN=${YARDLOCK_OWNER_DSN:-}
if [ "$DRY" = 0 ]; then
  [ -n "$OWNER_DSN" ] || { echo "set YARDLOCK_OWNER_DSN to the schema owner's DSN" >&2; exit 1; }
  for tool in kubectl openssl xxd; do
    command -v "$tool" >/dev/null 2>&1 || { echo "$tool is required" >&2; exit 1; }
  done
fi
case "$OWNER_DSN" in
  ''|postgres://*|postgresql://*) ;;
  *) echo "YARDLOCK_OWNER_DSN must be a postgres:// URL" >&2; exit 1 ;;
esac

umask 077
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

k() { kubectl -n "$NS" "$@"; }

# secret NAME KEY CONTENT-COMMAND...: create Secret NAME with one key whose value the command prints, unless it exists.
secret() {
  local name=$1 key=$2
  shift 2
  if [ "$DRY" = 1 ]; then
    local from='<generated>'
    [ "$1" = printf ] && from='<from the environment>'
    echo "kubectl -n $NS create secret generic $name --from-file=$key=$from"
    return
  fi
  if k get secret "$name" >/dev/null 2>&1; then
    echo "kept    secret/$name (exists)"
    return
  fi
  "$@" > "$work/$key"
  k create secret generic "$name" --from-file="$key=$work/$key" >/dev/null
  rm -f "$work/$key"
  echo "created secret/$name ($key)"
}

rand_b64() { openssl rand -base64 32 | tr -d '\n'; }

# role_dsn ROLE: the owner DSN with ROLE and a fresh password (hex, so no URL encoding is needed).
role_dsn() {
  local rest authority
  rest=${OWNER_DSN#*://}
  authority=${rest%%/*}
  printf 'postgres://%s:%s@%s%s' "$1" "$(openssl rand -hex 24)" "${authority##*@}" "${rest#"$authority"}"
}

# Ed25519 seed (hex) for the Secret; the matching public key (hex) is written to $work/NAME.pub.
seed() {
  openssl genpkey -algorithm ed25519 -out "$work/$1.pem"
  openssl pkey -in "$work/$1.pem" -pubout -outform DER | tail -c 32 | xxd -p -c 64 > "$work/$1.pub"
  openssl pkey -in "$work/$1.pem" -outform DER | tail -c 32 | xxd -p -c 64 | tr -d '\n'
  rm -f "$work/$1.pem"
}

# Public key (hex) of an Ed25519 Secret: from this run, or derived from the stored seed.
pubkey() {
  if [ "$DRY" = 1 ]; then echo "<public key of $1>"; return; fi
  if [ -s "$work/$1.pub" ]; then tr -d '\n' < "$work/$1.pub"; return; fi
  { printf '302e020100300506032b657004220420'; k get secret "$1" -o 'jsonpath={.data.key}' | base64 -d; } |
    xxd -r -p | openssl pkey -inform DER -pubout -outform DER | tail -c 32 | xxd -p -c 64 | tr -d '\n'
}

if [ "$DRY" = 1 ]; then
  echo "kubectl create namespace $NS  # if missing"
elif ! kubectl get namespace "$NS" >/dev/null 2>&1; then
  kubectl create namespace "$NS" >/dev/null
  echo "created namespace/$NS"
fi

secret yardlock-db-owner         dsn           printf '%s' "$OWNER_DSN"
secret yardlock-db               dsn           role_dsn "${PREFIX}_gateway"
secret yardlock-jobs-db          dsn           role_dsn "${PREFIX}_jobs"
secret yardlock-scan-db          dsn           role_dsn "${PREFIX}_scan"
secret yardlock-audit-db         dsn           role_dsn "${PREFIX}_audit"
secret yardlock-session          key           rand_b64
secret yardlock-oci              token-key     rand_b64
secret yardlock-terraform-module url-key       rand_b64
secret yardlock-scan-signing-key key           seed yardlock-scan-signing-key
secret yardlock-audit-anchor-key key           seed yardlock-audit-anchor-key
if [ -n "${YARDLOCK_OIDC_CLIENT_SECRET:-}" ] || [ "$DRY" = 1 ]; then
  secret yardlock-oidc client-secret printf '%s' "${YARDLOCK_OIDC_CLIENT_SECRET:-}"
else
  echo "skipped secret/yardlock-oidc: set YARDLOCK_OIDC_CLIENT_SECRET (or use only config.authProviders)"
fi

if [ "$DRY" = 1 ]; then
  echo "kubectl -n $NS create configmap yardlock-policy --from-file=policy.yaml=$POLICY"
elif k get configmap yardlock-policy >/dev/null 2>&1; then
  echo "kept    configmap/yardlock-policy (exists; update it with kubectl create ... --dry-run=client -o yaml | kubectl apply -f -)"
else
  k create configmap yardlock-policy --from-file="policy.yaml=$POLICY" >/dev/null
  echo "created configmap/yardlock-policy (from $POLICY)"
fi

cat <<EOF

Put these public keys into your values file (keep retired keys listed too, docs/runbooks/key-rotation.md):
config:
  scan:
    trustedKeys: ["$(pubkey yardlock-scan-signing-key)"]
  auditAnchor:
    trustedKeys: ["$(pubkey yardlock-audit-anchor-key)"]
EOF
if [ "$PREFIX" != yardlock ]; then
  cat <<EOF
  database:
    roles: {gateway: ${PREFIX}_gateway, jobs: ${PREFIX}_jobs, scan: ${PREFIX}_scan, audit: ${PREFIX}_audit}
EOF
fi
