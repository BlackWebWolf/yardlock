-- Verification material captured at ingest, and pinned Terraform signing keys. Additive only.
BEGIN;

-- One row per stored blob; the bytes live in the blob store under digest.
-- name is the file path for per-file kinds (raw_*) and empty otherwise.
CREATE TABLE version_provenance (
    version_id  bigint NOT NULL REFERENCES versions (id),
    kind        text NOT NULL CHECK (kind IN ('tf_shasums', 'tf_shasums_sig', 'tf_signing_key',
                    'npm_packument_version', 'npm_registry_keys',
                    'raw_checksum', 'raw_signature', 'raw_publisher_key')),
    name        text NOT NULL DEFAULT '',
    digest      text NOT NULL CHECK (digest <> ''),
    size        bigint NOT NULL CHECK (size >= 0),
    source_url  text NOT NULL DEFAULT '',
    fetched_at  timestamptz NOT NULL,
    PRIMARY KEY (version_id, kind, name, digest)
);

CREATE INDEX version_provenance_digest ON version_provenance (digest);

CREATE TABLE terraform_signing_keys (
    namespace    text NOT NULL,
    fingerprint  text NOT NULL CHECK (fingerprint = upper(fingerprint)),
    first_seen   timestamptz NOT NULL,
    last_seen    timestamptz NOT NULL,
    key_digest   text NOT NULL DEFAULT '',
    accepted_by  text NOT NULL DEFAULT '',
    reason       text NOT NULL DEFAULT '',
    PRIMARY KEY (namespace, fingerprint),
    CHECK (last_seen >= first_seen)
);

COMMIT;
