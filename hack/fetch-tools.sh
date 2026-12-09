#!/bin/sh
# Usage: fetch-tools.sh <amd64|arm64> <outdir>
# Installs trivy and osv-scanner for the target arch into <outdir>. Every download is checked against the sha256 pinned
# in tools.env AND against upstream's Sigstore/SLSA signature; any failure aborts (fail closed). Only the pinned
# cosign and slsa-verifier are executed, on the host arch.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
. "$here/tools.env"
. "$here/lib.sh"

arch=${1:?usage: fetch-tools.sh <amd64|arm64> <outdir>}
out=${2:?usage: fetch-tools.sh <amd64|arm64> <outdir>}
harch=$(host_arch)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir -p "$out"

gh=https://github.com
fetch "$gh/sigstore/cosign/releases/download/v${COSIGN_VERSION}/cosign-linux-${harch}" "$work/cosign"
check_sha256 "$(pick COSIGN "$harch")" "$work/cosign"
fetch "$gh/slsa-framework/slsa-verifier/releases/download/v${SLSA_VERIFIER_VERSION}/slsa-verifier-linux-${harch}" "$work/slsa-verifier"
check_sha256 "$(pick SLSA_VERIFIER "$harch")" "$work/slsa-verifier"
chmod 0555 "$work/cosign" "$work/slsa-verifier"

case "$arch" in amd64) tv=64bit ;; arm64) tv=ARM64 ;; *) echo "unsupported arch $arch" >&2; exit 1 ;; esac

# trivy: each release asset has a Sigstore bundle signed by the release workflow on the version tag.
tgz="trivy_${TRIVY_VERSION}_Linux-${tv}.tar.gz"
fetch "$gh/aquasecurity/trivy/releases/download/v${TRIVY_VERSION}/${tgz}" "$work/$tgz"
fetch "$gh/aquasecurity/trivy/releases/download/v${TRIVY_VERSION}/${tgz}.sigstore.json" "$work/$tgz.sigstore.json"
check_sha256 "$(pick TRIVY "$arch")" "$work/$tgz"
vre=$(printf '%s' "$TRIVY_VERSION" | sed 's/\./\\./g')
"$work/cosign" verify-blob \
  --bundle "$work/$tgz.sigstore.json" \
  --certificate-identity-regexp "^https://github\\.com/aquasecurity/trivy/\\.github/workflows/[^@/]+\\.ya?ml@refs/tags/v${vre}\$" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  "$work/$tgz" >/dev/null
tar -xzf "$work/$tgz" -C "$out" trivy

# osv-scanner: SLSA provenance (multiple.intoto.jsonl) from the slsa-github-generator.
fetch "$gh/google/osv-scanner/releases/download/v${OSV_VERSION}/osv-scanner_linux_${arch}" "$work/osv-scanner"
fetch "$gh/google/osv-scanner/releases/download/v${OSV_VERSION}/multiple.intoto.jsonl" "$work/multiple.intoto.jsonl"
check_sha256 "$(pick OSV "$arch")" "$work/osv-scanner"
"$work/slsa-verifier" verify-artifact "$work/osv-scanner" \
  --provenance-path "$work/multiple.intoto.jsonl" \
  --source-uri github.com/google/osv-scanner \
  --source-tag "v${OSV_VERSION}" >/dev/null
cp "$work/osv-scanner" "$out/osv-scanner"

chmod 0555 "$out/trivy" "$out/osv-scanner"
echo "verified trivy ${TRIVY_VERSION} and osv-scanner ${OSV_VERSION} (${arch})"
