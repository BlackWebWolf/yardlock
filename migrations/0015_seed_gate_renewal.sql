-- Groups the requester held when filing (policy seed gate), and the renewal request kind. Additive only.
BEGIN;

ALTER TABLE requests ADD COLUMN requester_groups text[] NOT NULL DEFAULT '{}';

ALTER TABLE requests DROP CONSTRAINT requests_kind_check;
ALTER TABLE requests ADD CONSTRAINT requests_kind_check CHECK (kind IN ('normal', 'seed', 'break_glass', 'renewal'));

CREATE INDEX requests_open_renewal_idx ON requests (feeds) WHERE kind = 'renewal' AND status NOT IN ('decided', 'cancelled');

COMMIT;
