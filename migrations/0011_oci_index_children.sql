-- OCI image structure for the package page: which manifests are platform children of an index, and the
-- unverified `created` time from each image config. Additive only.
BEGIN;

CREATE TABLE oci_index_children (
    index_id     bigint NOT NULL REFERENCES versions (id),
    child_id     bigint NOT NULL REFERENCES versions (id),
    position     integer NOT NULL CHECK (position >= 0),
    os           text NOT NULL DEFAULT '',
    architecture text NOT NULL DEFAULT '',
    variant      text NOT NULL DEFAULT '',
    PRIMARY KEY (index_id, child_id),
    CHECK (index_id <> child_id)
);
CREATE INDEX oci_index_children_child_idx ON oci_index_children (child_id);

-- Display only: image configs are publisher-controlled, so this never feeds the release-age gate.
CREATE TABLE oci_image_configs (
    version_id bigint PRIMARY KEY REFERENCES versions (id),
    created_at timestamptz NOT NULL
);

-- Indexes fetched before this migration list each direct child's manifest as "<12 hex>/manifest";
-- their platforms stay empty until the index is fetched again.
INSERT INTO oci_index_children (index_id, child_id, position)
SELECT f.version_id, c.id, (row_number() OVER (PARTITION BY f.version_id ORDER BY f.path))::integer - 1
FROM version_files f
JOIN versions p ON p.id = f.version_id
JOIN versions c ON c.package_id = p.package_id AND c.version = f.digest
WHERE p.format = 'oci' AND f.path ~ '^[0-9a-f]{12}/manifest$' AND c.id <> p.id
ON CONFLICT DO NOTHING;

COMMIT;
