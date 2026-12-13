# Tool provenance

Why: in March 2026 attackers published malicious Trivy v0.69.4-0.69.6 releases and images and force-pushed the
trivy-action/setup-trivy tags (CVE-2026-33634, GHSA-69fq-xp46-6x23). A sha256 copied from the same release page does
not defend against that. Every tool we run must pass the pinned sha256 **and** upstream's signature. All pins are in
`hack/tools.env`; `make verify-tools` re-runs every check (on macOS inside the pinned Go image through colima, nothing
is installed on the host).

## What is verified (checked against upstream on 2026-12-09)

| Tool | Version | Check | Upstream artifact |
|---|---|---|---|
| cosign | 3.1.6 | sha256 pin | release binary |
| slsa-verifier | 2.7.1 | sha256 pin | release binary |
| trivy | 0.77.0 | sha256 pin + `cosign verify-blob --bundle`; identity regexp `^https://github\.com/aquasecurity/trivy/\.github/workflows/[^@/]+\.ya?ml@refs/tags/v0\.77\.0$`, issuer `https://token.actions.githubusercontent.com` | `<asset>.sigstore.json` for every asset (the certificate SAN is `.../workflows/reusable-release.yaml@refs/tags/v0.77.0`, called from `release.yaml`) |
| osv-scanner | 2.7.1 | sha256 pin + `slsa-verifier verify-artifact --source-uri github.com/google/osv-scanner --source-tag v2.7.1` | `multiple.intoto.jsonl` (SLSA3, slsa-github-generator v2.1.0); no cosign bundle is published |
| grype | 0.122.1 | sha256 pin + `cosign verify-blob --bundle` of `grype_<v>_checksums.txt`, identity `https://github.com/anchore/grype/.github/workflows/release.yaml@refs/heads/main`, issuer `https://token.actions.githubusercontent.com`; the tarball line must be in the signed file; `LICENSE` must be Apache-2.0 | `grype_<v>_checksums.txt.sigstore.json` (only the checksums file is signed) |
| Grype DB | not shipped | upstream listing checksum only | downloaded by `vuln-db update` (`grype db update`); not part of the signed vuln-db artifact |
| terraform | 1.14.6 | `SHA256SUMS` GPG-verified against fingerprint `C874 011F 0AB4 0511 0D02 1055 3436 5D94 72D7 468F`, zip hashed against it | `SHA256SUMS`, `SHA256SUMS.sig` on releases.hashicorp.com |
| helm (client image only) | 4.3.3 | sha256 pin, also compared with the release's published `.sha256sum` | `helm-v<v>-linux-<arch>.tar.gz` on get.helm.sh |
| Trivy DB (`trivy-db:2`) | by digest | none available | upstream publishes no signature or referrers; digest recorded in the vuln-db artifact |
| Trivy Java DB | not shipped | none available | unsigned, same as above |

Used by: `Dockerfile` (scanner stage, both arches), `.github/workflows/linux-ci.yml` and `vuln-db.yml` (amd64),
`deploy/local/clients.Dockerfile` (terraform; inline copy of `fetch-terraform.sh` because its build context is
`deploy/local`, `make verify-tools` checks version and fingerprint match `tools.env`; the same for helm's version and
sha256 pins). Terraform is one version
everywhere.

## Failure handling

Fail closed. A mismatch or a verification error stops the build; do not add a fallback or `|| true`.

HashiCorp may rotate its signing credentials (HCSEC-2026-64). If the GPG check fails (unknown key, no VALIDSIG for the
pinned fingerprint), treat it as a possible compromise first: confirm the new fingerprint on hashicorp.com/security
through a second channel, then change `HASHICORP_GPG_FINGERPRINT` in `hack/tools.env` and `clients.Dockerfile` in a
reviewed change.

## Bumping a tool

1. Pick the version, list its assets with the GitHub releases API (read-only) and confirm the signature artifacts
   still exist.
2. Take the sha256 values from the release's `digest` fields, update `hack/tools.env`, and for trivy confirm the
   certificate identity still matches (decode the bundle certificate SAN).
3. `make verify-tools`, then `make image-local`.

The cosign-installer action in `image.yml`/`vuln-db.yml` (signing, SHA-pinned action) is separate from the cosign
binary used for verification here.
