#!/bin/sh
# Usage: fetch-terraform.sh <amd64|arm64> <outdir>   (needs gpg)
# Terraform zip -> sha256 from SHA256SUMS -> SHA256SUMS signed by the pinned HashiCorp key. HashiCorp may rotate its
# signing credentials (HCSEC-2026-64): an unknown key or a bad signature fails the build; never skip the check.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
. "$here/tools.env"
. "$here/lib.sh"

arch=${1:?usage: fetch-terraform.sh <amd64|arm64> <outdir>}
out=${2:?usage: fetch-terraform.sh <amd64|arm64> <outdir>}
command -v gpg >/dev/null 2>&1 || { echo "gpg not found" >&2; exit 1; }
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir -p "$out"

v=$TERRAFORM_VERSION
base="https://releases.hashicorp.com/terraform/${v}"
zip="terraform_${v}_linux_${arch}.zip"
fetch "${base}/${zip}" "$work/$zip"
fetch "${base}/terraform_${v}_SHA256SUMS" "$work/SHA256SUMS"
fetch "${base}/terraform_${v}_SHA256SUMS.sig" "$work/SHA256SUMS.sig"
fetch https://www.hashicorp.com/.well-known/pgp-key.txt "$work/hashicorp.asc"
export GNUPGHOME="$work/gnupg"
mkdir -m 700 "$GNUPGHOME"
gpg --batch --import "$work/hashicorp.asc" 2>/dev/null
gpg --batch --with-colons --fingerprint | awk -F: '/^fpr:/ {print $10}' | grep -qx "$HASHICORP_GPG_FINGERPRINT" \
  || { echo "pinned HashiCorp key ${HASHICORP_GPG_FINGERPRINT} not in downloaded keyring" >&2; exit 1; }
gpg --batch --status-fd 1 --verify "$work/SHA256SUMS.sig" "$work/SHA256SUMS" 2>/dev/null \
  | grep -Eq "^\[GNUPG:\] VALIDSIG .* ${HASHICORP_GPG_FINGERPRINT}\$" \
  || { echo "SHA256SUMS signature not valid for pinned key" >&2; exit 1; }
sum=$(awk -v f="$zip" '$2 == f {print $1}' "$work/SHA256SUMS")
[ -n "$sum" ] || { echo "$zip not in SHA256SUMS" >&2; exit 1; }
check_sha256 "$sum" "$work/$zip"
unzip -q -o "$work/$zip" terraform -d "$out"
chmod 0555 "$out/terraform"
echo "verified terraform ${v} (${arch})"
