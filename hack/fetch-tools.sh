#!/bin/sh
# Usage: fetch-tools.sh <amd64|arm64> <outdir>
# Installs trivy, osv-scanner and grype for the target arch into <outdir>. Every download is checked against the sha256 pinned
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

# grype: Anchore signs the release checksums file (Sigstore bundle, keyless, release.yaml run from main); the tarball
# must match both our pin and that signed file. The binary is shipped only under Apache-2.0.
gtgz="grype_${GRYPE_VERSION}_linux_${arch}.tar.gz"
gsums="grype_${GRYPE_VERSION}_checksums.txt"
gurl="$gh/anchore/grype/releases/download/v${GRYPE_VERSION}"
fetch "$gurl/$gtgz" "$work/$gtgz"
fetch "$gurl/$gsums" "$work/$gsums"
fetch "$gurl/$gsums.sigstore.json" "$work/$gsums.sigstore.json"
check_sha256 "$(pick GRYPE "$arch")" "$work/$gtgz"
"$work/cosign" verify-blob \
  --bundle "$work/$gsums.sigstore.json" \
  --certificate-identity "https://github.com/anchore/grype/.github/workflows/release.yaml@refs/heads/main" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  "$work/$gsums" >/dev/null
grep -qx "$(pick GRYPE "$arch")  $gtgz" "$work/$gsums" || { echo "grype: $gtgz is not in the signed checksums" >&2; exit 1; }
mkdir "$work/grype"
tar -xzf "$work/$gtgz" -C "$work/grype" grype LICENSE
{ grep -q '^ *Apache License$' "$work/grype/LICENSE" && grep -q '^ *Version 2\.0, January 2004$' "$work/grype/LICENSE"; } ||
  { echo "grype: LICENSE is not Apache-2.0" >&2; exit 1; }
cp "$work/grype/grype" "$out/grype"

chmod 0555 "$out/trivy" "$out/osv-scanner" "$out/grype"
echo "verified trivy ${TRIVY_VERSION}, osv-scanner ${OSV_VERSION} and grype ${GRYPE_VERSION} (${arch})"
