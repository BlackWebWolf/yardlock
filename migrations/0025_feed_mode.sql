-- A feed's serving mode lives with the feed, so `yardlock feeds apply` changes it without a restart. NULL = not
-- set by a feeds file: YARDLOCK_FEED_MODES decides, else enforce. Additive only.
BEGIN;

ALTER TABLE feeds ADD COLUMN mode text CHECK (mode IN ('enforce', 'shadow'));

COMMIT;
