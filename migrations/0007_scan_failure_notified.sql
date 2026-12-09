-- Scan-failure notifications move from the scan role to the jobs worker (F04/B1): the scan role only
-- inserts verdicts; the jobs worker notifies on error/fail runs and stamps notified_at. Additive only.
BEGIN;

ALTER TABLE scan_runs ADD COLUMN notified_at timestamptz;

-- Existing runs were notified by the scan role when they were stored.
UPDATE scan_runs SET notified_at = finished_at WHERE status IN ('error', 'fail');

CREATE INDEX scan_runs_unnotified_idx ON scan_runs (id)
    WHERE notified_at IS NULL AND status IN ('error', 'fail');

COMMIT;
