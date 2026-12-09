-- Sign-in providers and admin group assignments. Sessions remember the provider that signed them in, so
-- the group re-check goes back to it; existing rows came from the single OIDC issuer, now `default`.
-- user_identities records who signed in (and the IdP/static groups last seen); group_assignments grants
-- groups by (provider, verified email), also before the first sign-in. Additive only.
BEGIN;

ALTER TABLE sessions ADD COLUMN provider text NOT NULL DEFAULT 'default';

CREATE TABLE user_identities (
    provider       text        NOT NULL CHECK (provider <> ''),
    subject        text        NOT NULL CHECK (subject <> ''),
    email          text        NOT NULL DEFAULT '' CHECK (email = lower(email)),
    email_verified boolean     NOT NULL DEFAULT false,
    display        text        NOT NULL DEFAULT '',
    idp_groups     text[]      NOT NULL DEFAULT '{}',
    static_groups  text[]      NOT NULL DEFAULT '{}',
    first_seen_at  timestamptz NOT NULL,
    last_seen_at   timestamptz NOT NULL,
    PRIMARY KEY (provider, subject)
);

CREATE INDEX user_identities_email_idx ON user_identities (provider, email);
CREATE INDEX user_identities_subject_idx ON user_identities (subject);

CREATE TABLE group_assignments (
    provider    text        NOT NULL CHECK (provider <> ''),
    email       text        NOT NULL CHECK (email <> '' AND email = lower(email)),
    group_name  text        NOT NULL CHECK (group_name <> ''),
    assigned_by text        NOT NULL,
    assigned_at timestamptz NOT NULL,
    reason      text        NOT NULL CHECK (reason <> ''),
    PRIMARY KEY (provider, email, group_name)
);

COMMIT;
