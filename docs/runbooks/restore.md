# Restore

State lives in PostgreSQL (catalog, requests, decisions, scan runs, audit log, River job queue) and an S3 bucket (`quarantine/` and `approved/` blobs, content-addressed by digest). Configuration lives in the Helm values and Secrets.

## Order

1. Scale the gateway and worker Deployments to zero so nothing writes during the restore; pause the autoscalers (HPA/KEDA) first.
2. Restore PostgreSQL to the target point in time (managed PITR, or `pg_restore` of the last dump) into the database the `secrets.databaseDsn` Secret points at.
3. Restore S3: from object versions if the bucket is versioned, otherwise from the replica or backup bucket. Blobs are immutable and keyed by digest, so a bucket slightly newer than the database is fine. A bucket older than the database leaves versions without blobs (step 5).
4. Verify the audit chain on the restored database:

   ```sh
   YARDLOCK_DATABASE_DSN='postgres://...' yardlock audit verify
   ```

   Expect `audit chain ok`. On failure it prints `audit chain broken at seq N: <reason>` and exits 1; `--from N` and `--to N` narrow the range. A break at the tail can be a torn restore; a break in the middle of history means tampering or a bad backup: stop and escalate. The chain proves integrity up to its head only, so also compare the head seq with what you expect (an earlier `/audit/export`, monitoring).
5. Missing blobs: a version with a pinned digest but no blob is not served (404). Re-requesting it refetches from upstream, and the pinned digest is checked; different bytes raise a [digest mismatch](digest-mismatch.md), which is correct.
6. Scale the gateway up, watch `/readyz` and the 404 rate, then scale the worker. Queued scan jobs resume from the River tables.

## After restore

- Sessions stay valid if `YARDLOCK_SESSION_KEY` is unchanged.
- API tokens are stored as SHA-256 hashes and come back with the database. There is no DB-backed token store yet: `yardlock serve` loads hashed tokens from `YARDLOCK_API_TOKENS_FILE` (chart: `secrets.apiTokens`) into memory, so restore that secret too.
- Approvals made after the restore point are lost; re-approve them. The restored audit log is authoritative.
