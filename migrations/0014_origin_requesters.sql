-- Who asked for the version upstream of a promotion review; none of them may decide it.
BEGIN;

ALTER TABLE requests ADD COLUMN origin_requesters text[] NOT NULL DEFAULT '{}';

COMMIT;
