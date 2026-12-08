-- Approval flow (T31). Additive only.
BEGIN;

-- Set when a decision approves a version; cleared by the promote job once every blob is in approved/.
-- A version with blobs_pending is not servable. Rows written by older code stay false.
ALTER TABLE versions
    ADD COLUMN blobs_pending boolean NOT NULL DEFAULT false;

COMMIT;
