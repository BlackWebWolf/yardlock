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

## Addendum (B5, security review 2026-12 F14): DB roles and external anchors

The triggers bind every role except the table owner, and anyone who can write rows can recompute
the chain. Two changes make tampering through a runtime credential detectable:

**Roles.** `yardlock migrate` runs as the schema owner (`YARDLOCK_DATABASE_DSN_MIGRATE`), then
creates and grants the runtime roles (names from `YARDLOCK_DATABASE_ROLE_*`; idempotent; the SQL is
printed by `yardlock migrate --print-roles`). Gateway and jobs get DML only and `SELECT, INSERT` on
`audit_events`: no ownership, no `TRUNCATE`/`TRIGGER`, no `CREATE` on the schema, so they cannot
update, delete, truncate or disable the triggers. A read-only `audit` role runs verify and anchoring.
Migrate refuses roles that are superuser, `BYPASSRLS`, `CREATEROLE`, `CREATEDB`, or members of a
table owner or of another managed role. Passwords come from the role DSNs given to migrate and are
sent as SCRAM verifiers, never in clear text or logs. The owner (and a DB superuser) can still
rewrite history; anchors cover that.

**Anchors.** `yardlock audit anchor` (chart: hourly CronJob with its own key, the audit role and its
own service account) verifies the whole chain against every stored anchor, then signs

    JCS({type: "yardlock.audit_anchor.v1", seq, hash (hex), at (RFC 3339), key_id})

with a dedicated Ed25519 key (`YARDLOCK_AUDIT_ANCHOR_KEY_FILE`; `key_id` as for scan keys) and
writes it to `audit-anchors/<seq>-<time>.json` in the blob bucket or `YARDLOCK_AUDIT_ANCHOR_BUCKET`.
That bucket must have S3 Object Lock in compliance mode (bucket default retention, or per object via
`YARDLOCK_AUDIT_ANCHOR_RETENTION`), and only the anchor job's IAM role may write the prefix; the
gateway, jobs and scan IAM roles get no access to it. Nothing is written when the head is already
anchored. `yardlock audit verify --anchors` verifies the chain and checks that the row at every
anchored seq still has the anchored hash; each hash covers its predecessor, so a match pins rows
`1..seq`, and a missing anchored row means truncation. An unreadable, unsigned or untrusted anchor
fails verification (trusted keys: `YARDLOCK_AUDIT_ANCHOR_TRUSTED_KEYS`; keep retired keys listed).

`Verify(from > 1)` now fails when the predecessor row is missing instead of skipping the link.

Consequences: rows after the newest anchor are protected only by the chain until the next run (at
most the CronJob interval). An attacker with DB owner access and the anchor key can add anchors for
a rewritten chain but cannot remove or change earlier ones, so history before the theft still fails
verification. OCI tag moves (`SetAlias`) are audited as `version.alias` when the tag moves. Logins
and per-token use are still not audited (F14, open).
