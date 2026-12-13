-- Server-side UI sessions (F20). The cookie carries an opaque id; only its SHA-256 is stored, so a database
-- dump holds no usable cookie. refresh_token_enc is AES-GCM sealed under the session key. Additive only.
BEGIN;

CREATE TABLE sessions (
    id_hash            bytea       PRIMARY KEY CHECK (octet_length(id_hash) = 32),
    subject            text        NOT NULL CHECK (subject <> ''),
    display            text        NOT NULL DEFAULT '',
    groups             text[]      NOT NULL DEFAULT '{}',
    refresh_token_enc  bytea,
    user_agent         text        NOT NULL DEFAULT '',
    created_at         timestamptz NOT NULL,
    last_seen_at       timestamptz NOT NULL,
    expires_at         timestamptz NOT NULL,
    groups_checked_at  timestamptz NOT NULL,
    groups_verified_at timestamptz NOT NULL,
    revoked_at         timestamptz,
    revoked_by         text,
    revoke_reason      text
);

CREATE INDEX sessions_subject_idx ON sessions (subject) WHERE revoked_at IS NULL;
CREATE INDEX sessions_expires_idx ON sessions (expires_at);

COMMIT;
