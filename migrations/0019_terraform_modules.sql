-- Terraform modules: a new package format and a provenance kind for the module source record.
-- Each check is rebuilt from the values it holds now plus the new one, so formats added by other
-- migrations keep theirs whatever order they land in.
BEGIN;

CREATE FUNCTION pg_temp.widen_in_check(tbl regclass, con text, col text, extra text) RETURNS void
LANGUAGE plpgsql AS $$
DECLARE
    def  text;
    vals text[];
BEGIN
    SELECT pg_get_constraintdef(oid) INTO def FROM pg_constraint WHERE conrelid = tbl AND conname = con;
    IF def IS NULL THEN
        RAISE EXCEPTION 'check % on % not found', con, tbl;
    END IF;
    SELECT array_agg(DISTINCT m[1]) INTO vals FROM regexp_matches(def, '''([^'']+)''', 'g') AS m;
    IF extra = ANY (vals) THEN
        RETURN;
    END IF;
    vals := vals || extra;
    EXECUTE format('ALTER TABLE %s DROP CONSTRAINT %I', tbl, con);
    EXECUTE format('ALTER TABLE %s ADD CONSTRAINT %I CHECK (%I IN (%s))', tbl, con, col,
        (SELECT string_agg(quote_literal(v), ', ' ORDER BY v) FROM unnest(vals) AS v));
END $$;

SELECT pg_temp.widen_in_check('packages', 'packages_format_check', 'format', 'terraform-module');
SELECT pg_temp.widen_in_check('blocked_fetches', 'blocked_fetches_format_check', 'format', 'terraform-module');
SELECT pg_temp.widen_in_check('version_provenance', 'version_provenance_kind_check', 'kind', 'tf_module_source');

DROP FUNCTION pg_temp.widen_in_check(regclass, text, text, text);

COMMIT;
