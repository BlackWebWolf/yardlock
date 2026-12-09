#!/usr/bin/env bash
# Fetches (or renews) the Tailscale-issued certificate for this node's MagicDNS name and stores it
# as Secret yardlock-tls. Needs MagicDNS + HTTPS certificates enabled in the tailnet.
set -euo pipefail
umask 077
# shellcheck source=/dev/null
. /etc/yardlock/host.env
export KUBECONFIG=/etc/rancher/k3s/k3s.yaml

fqdn=$(tailscale status --json | python3 -c 'import json,sys; print(json.load(sys.stdin)["Self"]["DNSName"].rstrip("."))')
install -d -m 0700 /run/yardlock
work=$(mktemp -d /run/yardlock/tls.XXXXXX)
trap 'rm -rf "$work"' EXIT

tailscale cert --cert-file "$work/tls.crt" --key-file "$work/tls.key" "$fqdn"
kubectl -n "$NAMESPACE" create secret tls yardlock-tls --cert="$work/tls.crt" --key="$work/tls.key" \
  --dry-run=client -o yaml | kubectl apply -f - >/dev/null
echo "secret/yardlock-tls updated for ${fqdn}"
