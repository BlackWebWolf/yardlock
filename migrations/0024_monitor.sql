-- Continuous monitoring of approved versions. A feed's thresholds live with the feed (`monitor:` in the feeds file,
-- set by `yardlock feeds apply`). monitor_findings holds what re-scans found on a version after its approval in a
-- feed, one row per feed and advisory/rule id, so every action fires once. accepted_findings records an approver
-- accepting the risk of one finding in one feed. Additive only.
BEGIN;

ALTER TABLE feeds
    ADD COLUMN monitor_notify_at text NOT NULL DEFAULT 'high'
        CHECK (monitor_notify_at IN ('none', 'low', 'medium', 'high', 'critical')),
    ADD COLUMN monitor_revoke_at text NOT NULL DEFAULT 'none'
        CHECK (monitor_revoke_at IN ('none', 'low', 'medium', 'high', 'critical')),
    ADD COLUMN monitor_revoke_after interval NOT NULL DEFAULT '0';

-- The jobs worker claims runs with monitored_at NULL; the scan role cannot set it (no column grant).
ALTER TABLE scan_runs ADD COLUMN monitored_at timestamptz;

-- Runs stored before monitoring existed are not replayed: the next re-scan is compared with the approval time.
UPDATE scan_runs SET monitored_at = finished_at;

CREATE INDEX scan_runs_unmonitored_idx ON scan_runs (id) WHERE monitored_at IS NULL;

CREATE TABLE monitor_findings (
    version_id      bigint NOT NULL REFERENCES versions (id),
    feed_id         bigint NOT NULL REFERENCES feeds (id),
    finding_id      text NOT NULL,
    severity        text NOT NULL CHECK (severity IN ('unknown', 'info', 'low', 'medium', 'high', 'critical')),
    title           text NOT NULL DEFAULT '',
    first_seen_at   timestamptz NOT NULL,
    scan_run_id     bigint NOT NULL,
    notified_at     timestamptz,
    revoke_due_at   timestamptz,
    would_revoke_at timestamptz,
    revoked_at      timestamptz,
    PRIMARY KEY (version_id, feed_id, finding_id)
);
CREATE INDEX monitor_findings_due_idx ON monitor_findings (revoke_due_at)
    WHERE revoke_due_at IS NOT NULL AND revoked_at IS NULL;

CREATE TABLE accepted_findings (
    version_id  bigint NOT NULL REFERENCES versions (id),
    feed_id     bigint NOT NULL REFERENCES feeds (id),
    finding_id  text NOT NULL CHECK (finding_id <> ''),
    reason      text NOT NULL CHECK (reason <> ''),
    accepted_by text NOT NULL,
    accepted_at timestamptz NOT NULL,
    PRIMARY KEY (version_id, feed_id, finding_id)
);

COMMIT;
