-- Promotion chains: a request names a target feed, its feeds are the promotes_from chain from the head to the
-- target, and each version is decided feed by feed (one request item per version and feed). Old rows keep their
-- meaning: target_feed NULL = a request decided in all of its feeds at once, request_items.feed NULL = the item
-- covers all of its request's feeds.
BEGIN;

ALTER TABLE requests ADD COLUMN target_feed text;
ALTER TABLE requests ADD CONSTRAINT requests_target_last_feed
    CHECK (target_feed IS NULL OR feeds[cardinality(feeds)] = target_feed);

ALTER TABLE request_items ADD COLUMN feed text;
ALTER TABLE request_items DROP CONSTRAINT request_items_request_id_version_id_key;
CREATE UNIQUE INDEX request_items_request_version_feed_key ON request_items (request_id, version_id, feed) NULLS NOT DISTINCT;
CREATE INDEX request_items_pending_feed_idx ON request_items (version_id, feed) WHERE status = 'pending' AND feed IS NOT NULL;

COMMIT;
