-- Signed scan verdicts (ADR 0006), per-feed approver groups, full policy outcome. Additive only.
BEGIN;

-- Nullable so pre-signature rows and writers stay valid; policy treats an unsigned run as error.
ALTER TABLE scan_runs
    ADD COLUMN digest    text CHECK (digest ~ '^[a-z0-9]+:[a-f0-9]{32,}$'),
    ADD COLUMN key_id    text,
    ADD COLUMN signed_at timestamptz,
    ADD COLUMN signature bytea CHECK (octet_length(signature) = 64),
    ADD CONSTRAINT scan_runs_signed_together CHECK (
        (signature IS NULL) = (key_id IS NULL) AND (signature IS NULL) = (signed_at IS NULL)
        AND (signature IS NULL OR digest IS NOT NULL));

-- Empty = nobody may approve or promote into the feed (fail closed); set by config/admin.
ALTER TABLE feeds
    ADD COLUMN approver_groups text[] NOT NULL DEFAULT '{}';

-- core.Outcome.RuleIDs and ExpiresAt, previously dropped on store.
ALTER TABLE request_items
    ADD COLUMN outcome_rule_ids   text[] NOT NULL DEFAULT '{}',
    ADD COLUMN outcome_expires_at timestamptz;

COMMIT;
