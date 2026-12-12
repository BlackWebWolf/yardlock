-- Go modules format and its checksum-database provenance. Additive only.
BEGIN;

ALTER TABLE packages DROP CONSTRAINT packages_format_check;
ALTER TABLE packages ADD CONSTRAINT packages_format_check CHECK (format IN ('terraform', 'npm', 'oci', 'raw', 'go'));

ALTER TABLE blocked_fetches DROP CONSTRAINT blocked_fetches_format_check;
ALTER TABLE blocked_fetches ADD CONSTRAINT blocked_fetches_format_check CHECK (format IN ('terraform', 'npm', 'oci', 'raw', 'go'));

ALTER TABLE version_provenance DROP CONSTRAINT version_provenance_kind_check;
ALTER TABLE version_provenance ADD CONSTRAINT version_provenance_kind_check CHECK (kind IN ('tf_shasums', 'tf_shasums_sig',
    'tf_signing_key', 'npm_packument_version', 'npm_registry_keys', 'raw_checksum', 'raw_signature', 'raw_publisher_key',
    'go_sumdb_lookup', 'go_sumdb_key'));

COMMIT;
