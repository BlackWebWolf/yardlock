# Terraform provider signing key changed

## What it means

For each provider namespace the gateway records the GPG key fingerprint that signed `SHA256SUMS` on first sight. If a later release is signed by a different key, the upstream client fails with `signing key for namespace "<ns>" changed: recorded <old>, now <new>`. Nothing from that release is pinned or served. Versions already approved are unaffected.

A legitimate rotation and a compromise look identical from here, so a human decides.

## Response

1. Read namespace, old and new fingerprints from the error.
2. Verify out of band: publisher announcement or advisory, the registry's signing-key page, the publisher's security contact. Compare fingerprints in full. Do not trust only the channel that served the new key (in HCSEC-2026-64 the release pipeline was the compromised part).
3. Unconfirmed or suspicious: leave it blocked, tell the requesters, and handle it as a [digest mismatch](digest-mismatch.md) incident for that namespace, checking recent releases for re-published bytes.
4. Confirmed rotation: the recorded fingerprints live in the `terraform_signing_keys` table (first_seen, last_seen, armored key digest) and are never replaced implicitly. Pin the new fingerprint with `provenance.KeyStore.AcceptKey(ctx, namespace, fingerprint, actor, reason)` (`Catalog.AcceptSigningKey`). It adds the fingerprint next to the recorded ones, requires an actor and a reason, and appends a `signing_key.accept` audit event with the previous fingerprints. Repeating it is a no-op. Record the out-of-band verification in the reason.
5. Re-request the affected versions so they are scanned and pinned under the new key.
