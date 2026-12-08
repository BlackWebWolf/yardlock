-- Yardlock initial schema (PostgreSQL 16). River creates its own tables via its migrator.
BEGIN;

CREATE TABLE packages (
    id          bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    format      text NOT NULL CHECK (format IN ('terraform', 'npm', 'oci', 'raw')),
    name        text NOT NULL CHECK (name <> ''),
    upstream    text NOT NULL,
    created_at  timestamptz NOT NULL DEFAULT now(),
    UNIQUE (format, name)
);

CREATE TABLE versions (
    id                    bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    package_id            bigint NOT NULL REFERENCES packages (id),
    format                text NOT NULL,
    version               text NOT NULL CHECK (version <> ''),
    digest                text CHECK (digest ~ '^[a-z0-9]+:[a-f0-9]{32,}$'),
    size                  bigint CHECK (size >= 0),
    upstream_published_at timestamptz,
    state                 text NOT NULL DEFAULT 'discovered' CHECK (state IN (
        'discovered', 'requested', 'quarantined', 'needs_review',
        'approved', 'rejected', 'expired', 'revoked')),
    discovered_at         timestamptz NOT NULL DEFAULT now(),
    digest_pinned_at      timestamptz,
    state_changed_at      timestamptz NOT NULL DEFAULT now(),
    UNIQUE (format, package_id, version),
    CHECK ((digest IS NULL) = (digest_pinned_at IS NULL))
);
CREATE INDEX versions_state_idx ON versions (state);
CREATE INDEX versions_digest_idx ON versions (digest);

-- Pinned digest is immutable once set; transitions are validated in Go (core.AllowedTransition).
CREATE FUNCTION versions_digest_immutable() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF OLD.digest IS NOT NULL AND NEW.digest IS DISTINCT FROM OLD.digest THEN
        RAISE EXCEPTION 'version % digest is pinned', OLD.id USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER versions_digest_immutable BEFORE UPDATE ON versions
    FOR EACH ROW EXECUTE FUNCTION versions_digest_immutable();

CREATE TABLE version_files (
    version_id  bigint NOT NULL REFERENCES versions (id),
    path        text NOT NULL,
    digest      text NOT NULL CHECK (digest ~ '^[a-z0-9]+:[a-f0-9]{32,}$'),
    size        bigint NOT NULL CHECK (size >= 0),
    media_type  text NOT NULL DEFAULT '',
    PRIMARY KEY (version_id, path)
);
CREATE INDEX version_files_digest_idx ON version_files (digest);

CREATE TABLE version_aliases (
    package_id  bigint NOT NULL REFERENCES packages (id),
    alias       text NOT NULL,
    version_id  bigint NOT NULL REFERENCES versions (id),
    updated_at  timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (package_id, alias)
);

CREATE TABLE feeds (
    id                   bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    name                 text NOT NULL UNIQUE CHECK (name ~ '^[a-z][a-z0-9-]{0,62}$'),
    min_release_age      interval NOT NULL DEFAULT interval '7 days',
    default_approval_ttl interval,
    created_at           timestamptz NOT NULL DEFAULT now()
);
INSERT INTO feeds (name, min_release_age, default_approval_ttl) VALUES
    ('prod',    interval '7 days', interval '365 days'),
    ('staging', interval '7 days', interval '365 days'),
    ('sandbox', interval '0',      interval '30 days');

CREATE TABLE requests (
    id            bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    requester     text NOT NULL,
    requester_display text NOT NULL DEFAULT '',
    reason        text NOT NULL DEFAULT '',
    feeds         text[] NOT NULL CHECK (cardinality(feeds) > 0),
    status        text NOT NULL DEFAULT 'open' CHECK (status IN (
        'open', 'scanning', 'needs_review', 'decided', 'cancelled')),
    created_at    timestamptz NOT NULL DEFAULT now(),
    updated_at    timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX requests_status_idx ON requests (status, created_at);
CREATE INDEX requests_requester_idx ON requests (requester);

CREATE TABLE request_items (
    id              bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    request_id      bigint NOT NULL REFERENCES requests (id),
    version_id      bigint NOT NULL REFERENCES versions (id),
    outcome         text CHECK (outcome IN ('auto_approve', 'needs_review', 'reject', 'hold')),
    outcome_until   timestamptz,
    outcome_reasons text[] NOT NULL DEFAULT '{}',
    evaluated_at    timestamptz,
    UNIQUE (request_id, version_id),
    CHECK (outcome IS DISTINCT FROM 'hold' OR outcome_until IS NOT NULL)
);
CREATE INDEX request_items_version_idx ON request_items (version_id);

CREATE TABLE request_comments (
    id          bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    request_id  bigint NOT NULL REFERENCES requests (id),
    author      text NOT NULL,
    body        text NOT NULL CHECK (body <> ''),
    created_at  timestamptz NOT NULL DEFAULT now()
);

-- Self-approval (decider = requester) is rejected in the app (core.ErrSelfApproval);
-- a cross-table CHECK would need a trigger and system decisions have no request_item.
CREATE TABLE decisions (
    id               bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    request_item_id  bigint REFERENCES request_items (id),
    version_id       bigint NOT NULL REFERENCES versions (id),
    kind             text NOT NULL CHECK (kind IN ('approve', 'reject', 'revoke')),
    decider          text NOT NULL,
    decider_kind     text NOT NULL CHECK (decider_kind IN ('user', 'pipeline', 'token', 'system')),
    feeds            text[] NOT NULL DEFAULT '{}',
    reason           text NOT NULL DEFAULT '',
    expires_at       timestamptz,
    decided_at       timestamptz NOT NULL DEFAULT now(),
    CHECK (kind = 'revoke' OR request_item_id IS NOT NULL)
);
CREATE INDEX decisions_version_idx ON decisions (version_id);

CREATE TABLE feed_versions (
    feed_id      bigint NOT NULL REFERENCES feeds (id),
    version_id   bigint NOT NULL REFERENCES versions (id),
    decision_id  bigint NOT NULL REFERENCES decisions (id),
    approved_at  timestamptz NOT NULL DEFAULT now(),
    expires_at   timestamptz,
    revoked_at   timestamptz,
    PRIMARY KEY (feed_id, version_id),
    CHECK (expires_at IS NULL OR expires_at > approved_at)
);
CREATE INDEX feed_versions_version_idx ON feed_versions (version_id);

CREATE TABLE scan_runs (
    id           bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    version_id   bigint NOT NULL REFERENCES versions (id),
    scanner      text NOT NULL,
    status       text NOT NULL CHECK (status IN ('pass', 'warn', 'fail', 'error')),
    summary      text NOT NULL DEFAULT '',
    started_at   timestamptz NOT NULL,
    finished_at  timestamptz NOT NULL,
    CHECK (finished_at >= started_at)
);
CREATE INDEX scan_runs_version_idx ON scan_runs (version_id, scanner, finished_at DESC);

CREATE TABLE findings (
    id           bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    scan_run_id  bigint NOT NULL REFERENCES scan_runs (id) ON DELETE CASCADE,
    rule_id      text NOT NULL,
    severity     text NOT NULL CHECK (severity IN ('unknown', 'info', 'low', 'medium', 'high', 'critical')),
    title        text NOT NULL DEFAULT '',
    description  text NOT NULL DEFAULT '',
    location     text NOT NULL DEFAULT '',
    fixed_in     text NOT NULL DEFAULT '',
    url          text NOT NULL DEFAULT ''
);
CREATE INDEX findings_run_idx ON findings (scan_run_id);

-- Append-only, hash-chained. hash = sha256(prev_hash || canonical event JSON), computed in Go.
CREATE TABLE audit_events (
    seq        bigint PRIMARY KEY CHECK (seq > 0),
    at         timestamptz NOT NULL,
    actor      text NOT NULL,
    action     text NOT NULL,
    subject    text NOT NULL DEFAULT '',
    data       jsonb NOT NULL DEFAULT '{}',
    prev_hash  bytea NOT NULL CHECK (octet_length(prev_hash) = 32),
    hash       bytea NOT NULL UNIQUE CHECK (octet_length(hash) = 32)
);
CREATE INDEX audit_events_subject_idx ON audit_events (subject, seq);

CREATE FUNCTION audit_events_append_only() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'audit_events is append-only' USING ERRCODE = 'insufficient_privilege';
END $$;
CREATE TRIGGER audit_events_no_update BEFORE UPDATE OR DELETE ON audit_events
    FOR EACH ROW EXECUTE FUNCTION audit_events_append_only();
CREATE TRIGGER audit_events_no_truncate BEFORE TRUNCATE ON audit_events
    FOR EACH STATEMENT EXECUTE FUNCTION audit_events_append_only();

CREATE TABLE pull_log (
    id          bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    at          timestamptz NOT NULL DEFAULT now(),
    feed        text NOT NULL,
    version_id  bigint REFERENCES versions (id),
    digest      text,
    client      text NOT NULL DEFAULT '',
    served      boolean NOT NULL
);
CREATE INDEX pull_log_at_idx ON pull_log USING brin (at);
CREATE INDEX pull_log_version_idx ON pull_log (version_id, at);

COMMIT;
