#!/usr/bin/env bash
# Run as root on the host (SSM session) after `terraform apply` and host-setup. Idempotent:
#  - role DSN Secrets are re-rendered from SSM every run (picks up password rotation);
#  - session/OCI/scan/anchor keys and the admin API token are generated once and never overwritten.
# Writes only non-secret public keys to /etc/yardlock/values-keys.yaml. Prints no secret values.
set -euo pipefail
umask 077
# shellcheck source=/dev/null
. /etc/yardlock/host.env
# shellcheck source=aws.sh
. /usr/local/lib/yardlock/aws.sh
export KUBECONFIG=/etc/rancher/k3s/k3s.yaml
ns=$NAMESPACE

install -d -m 0700 /run/yardlock
work=$(mktemp -d /run/yardlock/secrets.XXXXXX)
trap 'rm -rf "$work"' EXIT

kubectl get namespace "$ns" >/dev/null

apply_secret() { # name, then kubectl create secret generic args (files only)
  local name=$1
  shift
  kubectl -n "$ns" create secret generic "$name" "$@" --dry-run=client -o yaml | kubectl apply -f - >/dev/null
  echo "secret/${name} applied"
}
exists() { kubectl -n "$ns" get secret "$1" >/dev/null 2>&1; }
hexof() { od -An -v -tx1 | tr -d ' \n'; }

db_host=$(ssm_get "$PARAM_PREFIX/db/endpoint")

# role-key  ssm-name  postgres-role  secret-name (chart defaults, values.yaml `secrets.*`)
while read -r key role secret; do
  ssm_get "$PARAM_PREFIX/db/${key}-password" >"$work/pw"
  # Passwords are alphanumeric (special=false), so no URL encoding is needed.
  printf 'postgres://%s:%s@%s:5432/%s?sslmode=require' "$role" "$(cat "$work/pw")" "$db_host" "$DB_NAME" >"$work/${key}.dsn"
  apply_secret "$secret" --from-file=dsn="$work/${key}.dsn"
done <<EOF
owner   $DB_ROLE_OWNER   yardlock-db-owner
gateway $DB_ROLE_GATEWAY yardlock-db
jobs    $DB_ROLE_JOBS    yardlock-jobs-db
scan    $DB_ROLE_SCAN    yardlock-scan-db
audit   $DB_ROLE_AUDIT   yardlock-audit-db
EOF

if ! exists yardlock-session; then
  openssl rand -base64 32 | tr -d '\n' >"$work/session"
  apply_secret yardlock-session --from-file=key="$work/session"
fi
if ! exists yardlock-oci; then
  openssl rand -base64 32 | tr -d '\n' >"$work/oci"
  apply_secret yardlock-oci --from-file=token-key="$work/oci"
fi

ed25519_seed() { # secret-name -> new hex seed in the secret's `key`
  openssl genpkey -algorithm ed25519 -out "$work/k.pem"
  openssl pkey -in "$work/k.pem" -outform DER | tail -c 32 | hexof >"$work/seed"
  apply_secret "$1" --from-file=key="$work/seed"
}
ed25519_pub() { # secret-name -> hex public key on stdout
  kubectl -n "$ns" get secret "$1" -o jsonpath='{.data.key}' | base64 -d |
    python3 -c 'import sys; sys.stdout.buffer.write(bytes.fromhex("302e020100300506032b657004220420" + sys.stdin.read().strip()))' >"$work/k.der"
  openssl pkey -inform DER -in "$work/k.der" -pubout -outform DER | tail -c 32 | hexof
}
exists yardlock-scan-signing-key || ed25519_seed yardlock-scan-signing-key
exists yardlock-audit-anchor-key || ed25519_seed yardlock-audit-anchor-key

secret_key() { kubectl -n "$ns" get secret "$1" -o jsonpath="{.data.${2//./\\.}}" | base64 -d; }

if ! exists yardlock-tokens; then
  token="ylk_$(openssl rand 32 | basenc --base64url | tr -d '=\n')"
  printf '%s' "$token" >/root/yardlock-admin-token
  chmod 0600 /root/yardlock-admin-token
  printf '{"sha256":"%s","subject":"private-test-admin","display":"private-test admin","groups":["admins","auditors"]}' \
    "$(printf '%s' "$token" | sha256sum | cut -d' ' -f1)" >"$work/admin.json"
  unset token
  printf '[%s]' "$(cat "$work/admin.json")" >"$work/tokens.json"
  apply_secret yardlock-tokens --from-file=tokens.json="$work/tokens.json" --from-file=admin.json="$work/admin.json"
  echo "admin API token written to /root/yardlock-admin-token (0600); move it to your password manager and delete the file"
fi

# Sign-in providers: Google (client secret from SSM, created by hand; optional) and, with TEST_IDP=1, the test
# IdP (chart testIdentityProvider) with generated users. Every key lands in Secret yardlock-auth.
auth_args=()
if [ -n "${GOOGLE_SECRET_PARAM:-}" ] && ssm_get "$GOOGLE_SECRET_PARAM" >"$work/google-client-secret" 2>/dev/null &&
  [ -s "$work/google-client-secret" ]; then
  auth_args+=(--from-file=google-client-secret="$work/google-client-secret")
else
  echo "no Google client secret at ${GOOGLE_SECRET_PARAM:-<unset>}: Google sign-in stays off"
fi

if [ "${TEST_IDP:-0}" = 1 ]; then
  fqdn=$(tailscale status --json | python3 -c 'import json,sys; print(json.load(sys.stdin)["Self"]["DNSName"].rstrip("."))')
  if ! exists yardlock-test-users; then
    python3 /usr/local/lib/yardlock/test-users.py new "$work/test-users"
    tu_args=()
    for f in "$work"/test-users/*; do tu_args+=(--from-file="$f"); done
    apply_secret yardlock-test-users "${tu_args[@]}"
    echo "test IdP users generated: kubectl -n $ns get secret yardlock-test-users -o jsonpath='{.data.passwords}' | base64 -d"
  fi
  install -d -m 0700 "$work/tu"
  for k in users.json tokens.json client-secret; do secret_key yardlock-test-users "$k" >"$work/tu/$k"; done
  python3 /usr/local/lib/yardlock/test-users.py devidp "$work/tu" "https://${fqdn}" >"$work/devidp.json"
  apply_secret yardlock-devidp --from-file=config.json="$work/devidp.json"
  apply_secret yardlock-oidc --from-file=client-secret="$work/tu/client-secret"
  auth_args+=(--from-file=devidp-client-secret="$work/tu/client-secret")
  secret_key yardlock-tokens admin.json >"$work/admin.json"
  python3 -c 'import json,sys; print(json.dumps([json.load(open(sys.argv[1]))] + json.load(open(sys.argv[2]))))' \
    "$work/admin.json" "$work/tu/tokens.json" >"$work/tokens.json"
  apply_secret yardlock-tokens --from-file=tokens.json="$work/tokens.json" --from-file=admin.json="$work/admin.json"
fi
if [ "${#auth_args[@]}" -gt 0 ]; then
  apply_secret yardlock-auth "${auth_args[@]}"
fi

scan_pub=$(ed25519_pub yardlock-scan-signing-key)
anchor_pub=$(ed25519_pub yardlock-audit-anchor-key)
install -d -m 0755 /etc/yardlock
umask 022
cat >/etc/yardlock/values-keys.yaml <<YAML
# Public keys only (generated by render-secrets.sh). Keep a copy: anchors stay verifiable only while
# their signer's public key is trusted, even after the private seed is gone.
config:
  scan:
    trustedKeys: ["${scan_pub}"]
  auditAnchor:
    trustedKeys: ["${anchor_pub}"]
YAML
echo "wrote /etc/yardlock/values-keys.yaml (scan ${scan_pub:0:16}..., anchor ${anchor_pub:0:16}...)"
