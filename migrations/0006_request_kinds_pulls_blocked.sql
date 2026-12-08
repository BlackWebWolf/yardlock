-- Request kinds and expiry, blocked fetch log, audit list filters (T01e). Additive only.
BEGIN;

ALTER TABLE requests
    ADD COLUMN kind       text NOT NULL DEFAULT 'normal' CHECK (kind IN ('normal', 'seed', 'break_glass')),
    ADD COLUMN expires_at timestamptz,
    ADD CONSTRAINT requests_break_glass_reason CHECK (kind <> 'break_glass' OR btrim(reason) <> '');

CREATE INDEX pull_log_served_version_idx ON pull_log (version_id, at DESC) WHERE served;

CREATE TABLE blocked_fetches (
    id       bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    at       timestamptz NOT NULL,
    feed     text NOT NULL,
    format   text NOT NULL CHECK (format IN ('terraform', 'npm', 'oci', 'raw')),
    package  text NOT NULL CHECK (package <> ''),
    version  text NOT NULL DEFAULT '',
    client   text NOT NULL DEFAULT ''
);
CREATE INDEX blocked_fetches_at_idx ON blocked_fetches USING brin (at);
CREATE INDEX blocked_fetches_feed_at_idx ON blocked_fetches (feed, at);

CREATE INDEX audit_events_action_idx ON audit_events (action, seq);
CREATE INDEX audit_events_actor_idx ON audit_events (actor, seq);

COMMIT;
