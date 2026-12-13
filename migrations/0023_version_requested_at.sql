-- When a version last entered requested, so verdicts of an earlier request no longer count as its scans (a
-- human approval without any is refused, scans_missing). NULL for versions requested before: every verdict
-- counts, as before. Additive only.
BEGIN;

ALTER TABLE versions ADD COLUMN requested_at timestamptz;

COMMIT;
