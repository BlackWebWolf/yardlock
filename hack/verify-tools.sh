#!/bin/sh
# Re-runs every tool provenance check locally (make verify-tools). Linux with gpg runs them directly; anywhere else
# (macOS) they run in the pinned VERIFY_IMAGE via Docker/colima, so nothing is installed on the host.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
. "$here/tools.env"

if [ "${1:-}" != "--inner" ]; then
  if [ "$(uname -s)" = Linux ] && command -v gpg >/dev/null 2>&1; then
    exec sh "$0" --inner
  fi
  sock="$HOME/.colima/default/docker.sock"
  if [ -z "${DOCKER_HOST:-}" ] && [ -S "$sock" ]; then export DOCKER_HOST="unix://$sock"; fi
  command -v docker >/dev/null 2>&1 || { echo "verify-tools: need docker (colima) or Linux with gpg" >&2; exit 1; }
  root=$(cd "$here/.." && pwd)
  exec docker run --rm -v "$root/hack:/hack:ro" -v "$root/deploy/local:/local:ro" -e CLIENTS_DOCKERFILE=/local/clients.Dockerfile \
    "$VERIFY_IMAGE" sh -c 'apk add --no-cache gnupg unzip >/dev/null && sh /hack/verify-tools.sh --inner'
fi

clients=${CLIENTS_DOCKERFILE:-$here/../deploy/local/clients.Dockerfile}
grep -q "^ARG TERRAFORM_VERSION=${TERRAFORM_VERSION}\$" "$clients" || { echo "clients.Dockerfile terraform version differs from tools.env" >&2; exit 1; }
grep -q "^ARG HASHICORP_GPG_FINGERPRINT=${HASHICORP_GPG_FINGERPRINT}\$" "$clients" || { echo "clients.Dockerfile key fingerprint differs from tools.env" >&2; exit 1; }
for v in "HELM_VERSION=$HELM_VERSION" "HELM_SHA256_AMD64=$HELM_SHA256_AMD64" "HELM_SHA256_ARM64=$HELM_SHA256_ARM64"; do
  grep -q "^ARG $v\$" "$clients" || { echo "clients.Dockerfile ${v%%=*} differs from tools.env" >&2; exit 1; }
done

out=$(mktemp -d)
trap 'rm -rf "$out"' EXIT
for arch in amd64 arm64; do
  sh "$here/fetch-tools.sh" "$arch" "$out/tools-$arch"
  sh "$here/fetch-terraform.sh" "$arch" "$out/tf-$arch"
done
echo "verify-tools: all provenance checks passed"
