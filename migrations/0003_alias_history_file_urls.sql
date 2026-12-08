-- Alias (OCI tag) history and upstream file URLs. Additive only.
BEGIN;

ALTER TABLE version_files
    ADD COLUMN url text NOT NULL DEFAULT '';

-- One row per alias -> version mapping ever seen; SetAlias bumps last_seen.
CREATE TABLE version_alias_history (
    package_id  bigint NOT NULL REFERENCES packages (id),
    alias       text NOT NULL,
    version_id  bigint NOT NULL REFERENCES versions (id),
    first_seen  timestamptz NOT NULL,
    last_seen   timestamptz NOT NULL,
    PRIMARY KEY (package_id, alias, version_id),
    CHECK (last_seen >= first_seen)
);

INSERT INTO version_alias_history (package_id, alias, version_id, first_seen, last_seen)
    SELECT package_id, alias, version_id, updated_at, updated_at FROM version_aliases;

COMMIT;
