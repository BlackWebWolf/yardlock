# ADR 0005: Hash-chained audit log

Status: accepted (amended T01b: RFC 8785 canonicalisation)

## Context
Approvals are compliance evidence. A DB admin or compromised service must not be able to silently
rewrite who approved what.

## Decision
`audit_events` is append-only (UPDATE/DELETE/TRUNCATE blocked by trigger). Each row stores
`prev_hash` and

    hash = SHA-256(prev_hash || JCS(event without the prev_hash and hash fields))

where `||` is byte concatenation of the raw 32-byte `prev_hash` and the UTF-8 bytes of the
canonical JSON, and JCS is the RFC 8785 JSON Canonicalization Scheme applied to the object
`{seq, at, actor, action, subject, data}` (keys as in the OpenAPI `AuditEvent`; `at` as an
RFC 3339 UTC string with nanosecond precision trimmed of trailing zeros, as Go's
`time.RFC3339Nano`). The first row's `prev_hash` is 32 zero bytes.
`AuditLog.Append` serialises writers (advisory lock or `SELECT ... FOR UPDATE` on the head) and
assigns a gapless `seq`. `AuditLog.Verify` recomputes the chain; `Export` streams JSON lines for
off-site storage. JCS is implemented in T12, not in the contracts.

## Consequences
- Tampering is detectable, not preventable; the latest head hash should be exported periodically
  (and later anchored externally) so truncating the tail is detectable too.
- Appends are serialised; fine at approval-event volume. Pull logs are NOT in the chain (`pull_log`).
- RFC 8785 makes the hash reproducible by any JCS implementation (external verifiers), but `data`
  must avoid values JCS cannot round-trip (non-finite numbers, integers beyond 2^53): store large
  ids as strings.
- The canonicalisation is part of the contract: changing it breaks verification of old rows.
