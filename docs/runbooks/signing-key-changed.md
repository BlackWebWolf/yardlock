# Terraform provider signing key changed

## What it means

For each provider namespace the gateway records the GPG key fingerprint that signed `SHA256SUMS` on first sight. If a later release is signed by a different key, the upstream client fails with `signing key for namespace "<ns>" changed: recorded <old>, now <new>`. Nothing from that release is pinned or served. Versions already approved are unaffected.

A legitimate rotation and a compromise look identical from here, so a human decides.

## Response

1. Read namespace, old and new fingerprints from the error.
2. Verify out of band: publisher announcement or advisory, the registry's signing-key page, the publisher's security contact. Compare fingerprints in full. Do not trust only the channel that served the new key (in HCSEC-2026-64 the release pipeline was the compromised part).
3. Unconfirmed or suspicious: leave it blocked, tell the requesters, and handle it as a [digest mismatch](digest-mismatch.md) incident for that namespace, checking recent releases for re-published bytes.
4. Confirmed rotation: the recorded key must be replaced. The `KeyStore` interface (`Observe`) only records on first sight and never replaces. Planned: an operator command or API call to accept a new fingerprint. Until it exists, the replacement is a reviewed manual change to the key store, noted in the incident.
5. Re-request the affected versions so they are scanned and pinned under the new key.
