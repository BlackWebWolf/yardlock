# ADR 0002: Content-addressed blobs with quarantine/ and approved/ prefixes

Status: accepted

## Context
A compromised upstream may republish different bytes under an existing version. Unscanned bytes must
never be served, and an approval must refer to exact bytes, not a name.

## Decision
Blobs are keyed by digest: `quarantine/sha256/<hex>` on fetch, copied to `approved/sha256/<hex>` by
`BlobStore.Promote` once the owning version is approved. The first fetch pins the digest in
`versions.digest` / `version_files.digest` (immutable, enforced by trigger). A later fetch with other
bytes is never stored over the pin: it returns `ErrDigestMismatch`, writes an audit event and notifies.

## Consequences
- Gateway serves or presigns only from `approved/`; a bucket policy can deny gateway reads of
  `quarantine/` entirely.
- Identical bytes shared across versions/formats (OCI layers) are stored once.
- Revocation does not delete blobs; serving is gated by the catalog (`Catalog.IsServable`), so
  presigned URL TTLs must stay short.
- Quarantine garbage collection is a later task.
