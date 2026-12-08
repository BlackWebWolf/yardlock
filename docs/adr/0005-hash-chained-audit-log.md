# ADR 0005: Hash-chained audit log

Status: accepted

## Context
Approvals are compliance evidence. A DB admin or compromised service must not be able to silently
rewrite who approved what.

## Decision
`audit_events` is append-only (UPDATE/DELETE/TRUNCATE blocked by trigger). Each row stores
`prev_hash` and `hash = SHA-256(prev_hash || canonical JSON{seq, at, actor, action, subject, data})`;
the first row's `prev_hash` is 32 zero bytes. `AuditLog.Append` serialises writers (advisory lock or
`SELECT ... FOR UPDATE` on the head) and assigns a gapless `seq`. `AuditLog.Verify` recomputes the
chain; `Export` streams JSON lines for off-site storage.

## Consequences
- Tampering is detectable, not preventable; the latest head hash should be exported periodically
  (and later anchored externally) so truncating the tail is detectable too.
- Appends are serialised; fine at approval-event volume. Pull logs are NOT in the chain (`pull_log`).
- Canonical JSON encoding is part of the contract: changing it breaks verification of old rows.
