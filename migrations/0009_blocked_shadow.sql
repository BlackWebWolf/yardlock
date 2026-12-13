-- Shadow-mode would-block records and CI context on blocked fetches (T53). Additive only.
BEGIN;

ALTER TABLE blocked_fetches
    ADD COLUMN would_block boolean NOT NULL DEFAULT false,
    ADD COLUMN ci_project  text NOT NULL DEFAULT '',
    ADD COLUMN ci_pipeline text NOT NULL DEFAULT '';

COMMIT;
