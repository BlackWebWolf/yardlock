-- Compliance reports: the pull log keeps a readable name for the client (a GitLab project path rather than
-- its numeric id), and the changes report reads decisions by time. Additive only.
BEGIN;

ALTER TABLE pull_log ADD COLUMN client_display text NOT NULL DEFAULT '';

CREATE INDEX decisions_decided_at_idx ON decisions (decided_at);

COMMIT;
