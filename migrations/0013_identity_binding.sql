-- Group assignments bind to the identity (provider + subject), not the email. subject = '' is an email
-- pre-assignment that binds to the first identity signing in with that verified email. Existing email
-- assignments are bound to every verified identity that has that email today, so nobody gains or loses access.
-- access_requests records sign-ins that had no group, for admins to grant or dismiss.
BEGIN;

ALTER TABLE group_assignments ADD COLUMN subject text NOT NULL DEFAULT '';
ALTER TABLE group_assignments DROP CONSTRAINT group_assignments_pkey;
ALTER TABLE group_assignments DROP CONSTRAINT group_assignments_email_check;
ALTER TABLE group_assignments ADD CONSTRAINT group_assignments_email_check
    CHECK (email = lower(email) AND (subject <> '' OR email <> ''));

INSERT INTO group_assignments (provider, subject, email, group_name, assigned_by, assigned_at, reason)
SELECT a.provider, u.subject, a.email, a.group_name, a.assigned_by, a.assigned_at, a.reason
FROM group_assignments a
JOIN user_identities u ON u.provider = a.provider AND u.email = a.email AND u.email_verified
WHERE a.subject = '';

DELETE FROM group_assignments a
WHERE a.subject = '' AND EXISTS (
    SELECT 1 FROM user_identities u WHERE u.provider = a.provider AND u.email = a.email AND u.email_verified);

CREATE UNIQUE INDEX group_assignments_bound_idx ON group_assignments (provider, subject, group_name) WHERE subject <> '';
CREATE UNIQUE INDEX group_assignments_pending_idx ON group_assignments (provider, email, group_name) WHERE subject = '';

CREATE TABLE access_requests (
    provider         text        NOT NULL CHECK (provider <> ''),
    subject          text        NOT NULL CHECK (subject <> ''),
    email            text        NOT NULL DEFAULT '' CHECK (email = lower(email)),
    display          text        NOT NULL DEFAULT '',
    first_attempt_at timestamptz NOT NULL,
    last_attempt_at  timestamptz NOT NULL,
    attempts         integer     NOT NULL DEFAULT 1 CHECK (attempts > 0),
    dismissed_at     timestamptz,
    dismissed_by     text,
    PRIMARY KEY (provider, subject)
);

CREATE INDEX access_requests_evict_idx ON access_requests ((dismissed_at IS NULL), last_attempt_at);

COMMIT;
