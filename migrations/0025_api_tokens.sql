-- Personal API tokens. Signed-in users create them in the UI; a token acts as its owner with the owner's groups
-- resolved at use, so no groups are stored here. Only the SHA-256 of the secret and its first characters (prefix,
-- for display) are kept, so a database dump holds no usable token. Additive only.
BEGIN;

CREATE TABLE api_tokens (
    id            bigint      GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    token_hash    bytea       NOT NULL UNIQUE CHECK (octet_length(token_hash) = 32),
    prefix        text        NOT NULL CHECK (prefix <> ''),
    provider      text        NOT NULL CHECK (provider <> ''),
    subject       text        NOT NULL CHECK (subject <> ''),
    display       text        NOT NULL DEFAULT '',
    name          text        NOT NULL CHECK (name <> '' AND char_length(name) <= 100),
    created_at    timestamptz NOT NULL,
    expires_at    timestamptz NOT NULL CHECK (expires_at > created_at),
    last_used_at  timestamptz,
    revoked_at    timestamptz,
    revoked_by    text,
    revoke_reason text
);

CREATE INDEX api_tokens_subject_idx ON api_tokens (subject, created_at DESC);
CREATE INDEX api_tokens_live_idx ON api_tokens (expires_at) WHERE revoked_at IS NULL;

COMMIT;
