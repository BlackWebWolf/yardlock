-- Terraform h1: (dirhash of the unpacked archive), computed at ingest so the mirror never re-reads archives.
BEGIN;

ALTER TABLE version_files ADD COLUMN h1 text NOT NULL DEFAULT '';

COMMIT;
