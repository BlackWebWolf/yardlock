-- Helm charts: the helm format and its ingest provenance (index entry, verifying keyring). Additive only.
BEGIN;

ALTER TABLE packages DROP CONSTRAINT packages_format_check,
    ADD CONSTRAINT packages_format_check CHECK (format IN ('terraform', 'npm', 'oci', 'raw', 'helm'));

ALTER TABLE blocked_fetches DROP CONSTRAINT blocked_fetches_format_check,
    ADD CONSTRAINT blocked_fetches_format_check CHECK (format IN ('terraform', 'npm', 'oci', 'raw', 'helm'));

ALTER TABLE version_provenance DROP CONSTRAINT version_provenance_kind_check,
    ADD CONSTRAINT version_provenance_kind_check CHECK (kind IN ('tf_shasums', 'tf_shasums_sig', 'tf_signing_key',
        'npm_packument_version', 'npm_registry_keys',
        'raw_checksum', 'raw_signature', 'raw_publisher_key',
        'helm_index_entry', 'helm_keyring'));

COMMIT;
