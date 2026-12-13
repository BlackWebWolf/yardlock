# Restore

State lives in PostgreSQL (catalog, requests, decisions, scan runs, audit log, River job queue) and an S3 bucket (`quarantine/` and `approved/` blobs, content-addressed by digest). Configuration lives in the Helm values and Secrets.

## Order

1. Scale the gateway, jobs and worker Deployments to zero so nothing writes during the restore; pause the autoscalers (HPA/KEDA) and suspend the audit-anchor CronJob (`kubectl patch cronjob <release>-audit-anchor -p '{"spec":{"suspend":true}}'`) first.
2. Restore PostgreSQL to the target point in time (managed PITR, or `pg_restore` of the last dump) into the database the `secrets.migrateDatabaseDsn` (owner) Secret points at. Restore as the owner role so it owns the tables again. Roles are cluster-wide and not in a database dump: on a new cluster, or after `pg_restore --no-owner --no-privileges`, run `yardlock migrate` (the chart's migrate Job, or by hand with `YARDLOCK_DATABASE_DSN_MIGRATE` and the role DSNs) to recreate the roles, passwords, grants and the row-level security policies on the River tables. Migrate refuses a runtime role that owns tables; `REASSIGN OWNED BY <role> TO <owner>` first.
3. Restore S3: from object versions if the bucket is versioned, otherwise from the replica or backup bucket. Blobs are immutable and keyed by digest, so a bucket slightly newer than the database is fine. A bucket older than the database leaves versions without blobs (step 5). Never restore or rewrite `audit-anchors/`: it is the independent evidence (Object Lock prevents it anyway).
4. Verify the audit chain on the restored database against the anchors:

   ```sh
   YARDLOCK_DATABASE_DSN_AUDIT='postgres://yardlock_audit:...@.../yardlock' \
   YARDLOCK_BLOB_BACKEND=s3 YARDLOCK_S3_BUCKET=<bucket> [YARDLOCK_AUDIT_ANCHOR_BUCKET=<anchor bucket>] \
   YARDLOCK_AUDIT_ANCHOR_TRUSTED_KEYS=<hex pub>[,<retired hex pub>...] \
     yardlock audit verify --anchors
   ```

   Expect `audit chain ok: head H, N anchors, anchored to seq A`. On failure it prints `audit chain broken at seq N: <reason>` and exits 1:
   - `hash differs from anchor ...: history rewritten`: rows up to N differ from what was anchored. The chain may still verify on its own (an attacker with DB write recomputed it); trust the anchor, stop and escalate.
   - `anchored event missing ...: chain truncated`: the database ends before an anchored seq. Expected when restoring to a point in time *before* that anchor: the events between the restore point and the anchor are lost, the error names the first lost seq. Compare the anchor's time (`at` in `audit-anchors/<seq>-<time>.json`) with the restore point; if the anchor is newer than the restore point this is the known loss, record it, else escalate.
   - `prev_hash mismatch` / `hash mismatch` / `missing event` / `missing predecessor`: the chain itself is broken; a break at the tail can be a torn restore, one in the middle of history means tampering or a bad backup: stop and escalate.

   Without `--anchors` (`yardlock audit verify [--from N] [--to N]`) only the chain's internal consistency is checked; that proves nothing against someone who could write the database.
5. After a restore to an earlier point in time, anchors newer than the restore point no longer match and make every later `audit anchor` run fail (by design: it refuses to anchor a chain that contradicts an anchor). Keep those objects (they are locked) and move anchoring on: copy the anchors that still verify to a new prefix or bucket (`YARDLOCK_AUDIT_ANCHOR_BUCKET`), document the gap (seq range and times) in the incident record, then resume the CronJob.
6. Missing blobs: a version with a pinned digest but no blob is not served (404). Re-requesting it refetches from upstream, and the pinned digest is checked; different bytes raise a [digest mismatch](digest-mismatch.md), which is correct.
7. Scale the gateway and jobs worker up, watch `/readyz` and the 404 rate, then scale the scan worker and resume the audit-anchor CronJob. Queued scan jobs resume from the River tables.

## After restore

- Sessions live in the database: those in the restored snapshot stay valid if `YARDLOCK_SESSION_KEY` is unchanged and they are inside their lifetime; revocations made after the restore point are lost, so revoke again anyone offboarded since (`POST /api/v1/admin/sessions/revoke`).
- Personal API tokens are stored as SHA-256 hashes and come back with the database; revocations made after the restore point are lost, so revoke them again. Static tokens are not in the database: `yardlock serve` loads them from `YARDLOCK_API_TOKENS_FILE` (chart: `secrets.apiTokens`) into memory, so restore that secret too.
- Approvals made after the restore point are lost; re-approve them. The restored audit log is authoritative.
