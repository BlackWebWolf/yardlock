-- Evaluation is triggered by the jobs worker, not the scan role (B1): it claims stored verdicts with
-- evaluation_enqueued_at NULL, enqueues evaluate in the same transaction and stamps the run. Additive only.
BEGIN;

ALTER TABLE scan_runs ADD COLUMN evaluation_enqueued_at timestamptz;

-- Existing runs were evaluated when they were stored.
UPDATE scan_runs SET evaluation_enqueued_at = finished_at;

CREATE INDEX scan_runs_unevaluated_idx ON scan_runs (id) WHERE evaluation_enqueued_at IS NULL;

COMMIT;
