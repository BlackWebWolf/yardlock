# Digest mismatch alert

## What it means

The first fetch of a version pins its content digest. A later fetch of the same version returned different bytes, or the publisher checksum no longer matches the bytes. Yardlock never serves the new bytes: clients get the format's 404, and the catalog writes an audit event `version.digest_mismatch` with data `{pinned, seen}` (notification kind `blob.digest_mismatch`). The Terraform and raw upstream clients raise the same error when SHA256SUMS, the registry-reported hash, or the publisher checksum disagree with the downloaded archive.

Publishers do not re-publish a released version. Treat this as possible upstream compromise, the class of incident behind HashiCorp HCSEC-2026-64, until proven otherwise. Harmless causes are rare (a re-tagged release after a failed build, a mirror serving a different file).

## Response

1. Do not approve anything new for this package. Clients stay safe: they keep getting the pinned, approved blob.
2. Find the event: `GET /audit/export` and filter `action = "version.digest_mismatch"`. Note the version and the `pinned` and `seen` digests.
3. Compare with the publisher: release page, registry page, advisory, checksum file. Ask the publisher if there is no explanation. Do not run the `seen` bytes outside a sandbox.
4. Pinned digest is the legitimate one: nothing more to do; keep the alert open until the publisher confirms.
5. New bytes are legitimate, or the pinned ones are suspect: revoke the version (`POST /versions/{id}/revoke`, terminal), then request the replacement through the normal flow so it is scanned as a new digest.
6. Compromise plausible: revoke every approved version of the package published near the incident, use the pull log (`pull_log`: feed, version, digest, client) to see who fetched it, rotate credentials of those CI projects, and report upstream.
7. Run `yardlock audit verify` and attach the audit seq range to the incident.

For Terraform providers also read [signing key changed](signing-key-changed.md): a re-published release often comes with a different signer.
