package pgsession

import (
	"context"
	"errors"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/BlackWebWolf/yardlock/internal/auth"
	"github.com/BlackWebWolf/yardlock/internal/core"
)

// accessRequestsLock serialises the access-request cap (pg_advisory_xact_lock key).
const accessRequestsLock = 0x7961726c6f636b01

// Directory is the PostgreSQL auth.Directory (user_identities, group_assignments, access_requests). Changes and
// their hash-chained audit events commit together; a removal also strips the groups from the user's live sessions
// and forces their re-check in the same transaction.
type Directory struct {
	Pool  *pgxpool.Pool
	Audit AuditAppender
}

var _ auth.Directory = (*Directory)(nil)

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

func (d *Directory) Assigned(ctx context.Context, provider, subject, email string, verified bool) ([]string, error) {
	email = auth.NormalizeEmail(email)
	rows, err := d.Pool.Query(ctx, `SELECT DISTINCT group_name FROM group_assignments
		WHERE provider = $1 AND ((subject = $2 AND $2 <> '') OR (subject = '' AND $4 AND $3 <> '' AND email = $3)) ORDER BY group_name`,
		provider, subject, email, verified)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[string])
}

func (d *Directory) Seen(ctx context.Context, u auth.UserSeen) error {
	email := auth.NormalizeEmail(u.Email)
	return pgx.BeginFunc(ctx, d.Pool, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO user_identities (provider, subject, email, email_verified, display, idp_groups,
			static_groups, first_seen_at, last_seen_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $8)
			ON CONFLICT (provider, subject) DO UPDATE SET email = EXCLUDED.email, email_verified = EXCLUDED.email_verified,
			display = EXCLUDED.display, idp_groups = EXCLUDED.idp_groups, static_groups = EXCLUDED.static_groups,
			last_seen_at = EXCLUDED.last_seen_at`,
			u.Provider, u.Subject, email, u.EmailVerified, u.Display, nonNil(u.IdPGroups), nonNil(u.StaticGroups), u.At)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `DELETE FROM access_requests WHERE provider = $1 AND subject = $2`, u.Provider, u.Subject); err != nil {
			return err
		}
		if !u.EmailVerified || email == "" {
			return nil
		}
		_, err = tx.Exec(ctx, `WITH bound AS (
				DELETE FROM group_assignments WHERE provider = $1 AND subject = '' AND email = $3
				RETURNING provider, email, group_name, assigned_by, assigned_at, reason)
			INSERT INTO group_assignments (provider, subject, email, group_name, assigned_by, assigned_at, reason)
			SELECT provider, $2, email, group_name, assigned_by, assigned_at, reason FROM bound
			ON CONFLICT (provider, subject, group_name) WHERE subject <> '' DO NOTHING`, u.Provider, u.Subject, email)
		return err
	})
}

type assignmentKey struct{ provider, subject, email string }

func keyOf(provider, subject, email string) assignmentKey {
	if subject != "" {
		email = ""
	}
	return assignmentKey{provider, subject, email}
}

func (d *Directory) assignments(ctx context.Context, keys []assignmentKey) (map[assignmentKey][]auth.GroupAssignment, error) {
	out := map[assignmentKey][]auth.GroupAssignment{}
	if len(keys) == 0 {
		return out, nil
	}
	var provs, subs, emails []string
	for _, k := range keys {
		provs, subs, emails = append(provs, k.provider), append(subs, k.subject), append(emails, k.email)
	}
	rows, err := d.Pool.Query(ctx, `SELECT provider, subject, email, group_name, assigned_by, assigned_at, reason FROM group_assignments
		WHERE (provider, subject, CASE WHEN subject = '' THEN email ELSE '' END) IN
			(SELECT * FROM unnest($1::text[], $2::text[], $3::text[])) ORDER BY group_name`, provs, subs, emails)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var a auth.GroupAssignment
		if err := rows.Scan(&a.Provider, &a.Subject, &a.Email, &a.Group, &a.By, &a.At, &a.Reason); err != nil {
			return nil, err
		}
		k := keyOf(a.Provider, a.Subject, a.Email)
		out[k] = append(out[k], a)
	}
	return out, rows.Err()
}

func likeEscape(s string) string {
	r := make([]rune, 0, len(s))
	for _, c := range s {
		if c == '\\' || c == '%' || c == '_' {
			r = append(r, '\\')
		}
		r = append(r, c)
	}
	return string(r)
}

// Users lists identities, identities granted groups that have not signed in since, and unbound
// pre-assignments whose email or display name contains query.
func (d *Directory) Users(ctx context.Context, query string, limit int) ([]auth.DirectoryUser, error) {
	pat := "%" + likeEscape(auth.NormalizeEmail(query)) + "%"
	rows, err := d.Pool.Query(ctx, `
		SELECT provider, subject, email, email_verified, display, idp_groups, static_groups, last_seen_at
		FROM user_identities WHERE lower(email || ' ' || display) LIKE $1
		UNION ALL
		SELECT DISTINCT ON (a.provider, a.subject, CASE WHEN a.subject = '' THEN a.email ELSE '' END)
			a.provider, a.subject, a.email, false, '', '{}'::text[], '{}'::text[], NULL::timestamptz
		FROM group_assignments a
		WHERE a.email LIKE $1 AND NOT EXISTS (
			SELECT 1 FROM user_identities u WHERE u.provider = a.provider AND u.subject = a.subject)
		ORDER BY 3, 1, 2 LIMIT $2`, pat, limit)
	if err != nil {
		return nil, err
	}
	var users []auth.DirectoryUser
	for rows.Next() {
		var u auth.DirectoryUser
		if err := rows.Scan(&u.Provider, &u.Subject, &u.Email, &u.EmailVerified, &u.Display, &u.IdPGroups, &u.StaticGroups, &u.LastSeen); err != nil {
			rows.Close()
			return nil, err
		}
		users = append(users, u)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	keys := make([]assignmentKey, 0, len(users))
	for _, u := range users {
		keys = append(keys, keyOf(u.Provider, u.Subject, u.Email))
	}
	as, err := d.assignments(ctx, keys)
	if err != nil {
		return nil, err
	}
	for i, u := range users {
		users[i].Assignments = as[keyOf(u.Provider, u.Subject, u.Email)]
	}
	return users, nil
}

func (d *Directory) Identity(ctx context.Context, subject string) (string, string, bool, error) {
	var provider, email string
	err := d.Pool.QueryRow(ctx, `SELECT provider, email FROM (
			SELECT provider, email, last_seen_at AS at, 0 AS src FROM user_identities WHERE subject = $1
			UNION ALL
			SELECT provider, email, assigned_at, 1 FROM group_assignments WHERE subject = $1 AND $1 <> '') x
		ORDER BY src, at DESC LIMIT 1`, subject).Scan(&provider, &email)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", "", false, nil
	}
	return provider, email, err == nil, err
}

func (d *Directory) Subjects(ctx context.Context, provider, email string) ([]string, error) {
	rows, err := d.Pool.Query(ctx, `SELECT subject FROM user_identities WHERE provider = $1 AND email = $2 AND email_verified
		ORDER BY subject`, provider, auth.NormalizeEmail(email))
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[string])
}

func (d *Directory) emit(ctx context.Context, tx pgx.Tx, action, subject, actor string, at time.Time, data map[string]any) error {
	if d.Audit == nil {
		return nil
	}
	_, err := d.Audit(ctx, tx, core.AuditEvent{At: at, Actor: actor, Action: action, Subject: subject, Data: data})
	return err
}

func (d *Directory) insert(ctx context.Context, tx pgx.Tx, a auth.GroupAssignment) (bool, error) {
	conflict := `(provider, email, group_name) WHERE subject = ''`
	if a.Subject != "" {
		conflict = `(provider, subject, group_name) WHERE subject <> ''`
	}
	tag, err := tx.Exec(ctx, `INSERT INTO group_assignments (provider, subject, email, group_name, assigned_by, assigned_at, reason)
		VALUES ($1, $2, $3, $4, $5, $6, $7) ON CONFLICT `+conflict+` DO NOTHING`,
		a.Provider, a.Subject, a.Email, a.Group, a.By, a.At, a.Reason)
	return err == nil && tag.RowsAffected() > 0, err
}

// groupsLock serialises group changes, so concurrent admin removals cannot both see another admin left.
const groupsLock = 0x7961726c6f636b02

func (d *Directory) ChangeGroups(ctx context.Context, c auth.GroupChange) (auth.GroupChangeResult, error) {
	var res auth.GroupChangeResult
	err := pgx.BeginFunc(ctx, d.Pool, func(tx pgx.Tx) error {
		res = auth.GroupChangeResult{}
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, int64(groupsLock)); err != nil {
			return err
		}
		if c.AccessRequest {
			if c.Subject == "" {
				return auth.ErrAccessRequestNotFound
			}
			err := tx.QueryRow(ctx, `DELETE FROM access_requests WHERE provider = $1 AND subject = $2 AND dismissed_at IS NULL RETURNING email`,
				c.Provider, c.Subject).Scan(&c.Email)
			if errors.Is(err, pgx.ErrNoRows) {
				return auth.ErrAccessRequestNotFound
			}
			if err != nil {
				return err
			}
		}
		for _, g := range c.Add {
			if slices.Contains(res.Added, g) {
				continue
			}
			ok, err := d.insert(ctx, tx, auth.GroupAssignment{Provider: c.Provider, Subject: c.Subject, Email: c.Email, Group: g, By: c.By, Reason: c.Reason, At: c.At})
			if err != nil {
				return err
			}
			if ok {
				res.Added = append(res.Added, g)
			}
		}
		for _, g := range c.Remove {
			if slices.Contains(c.Add, g) || slices.Contains(res.Removed, g) {
				continue
			}
			var email string
			err := tx.QueryRow(ctx, `DELETE FROM group_assignments WHERE provider = $1 AND subject = $2 AND group_name = $3
				AND (subject <> '' OR email = $4) RETURNING email`, c.Provider, c.Subject, g, c.Email).Scan(&email)
			if errors.Is(err, pgx.ErrNoRows) {
				continue
			}
			if err != nil {
				return err
			}
			if c.Email == "" {
				c.Email = email
			}
			res.Removed = append(res.Removed, g)
		}
		if slices.ContainsFunc(res.Removed, func(g string) bool { return slices.Contains(c.AdminGroups, g) }) {
			var n int
			err := tx.QueryRow(ctx, `SELECT count(*) FROM (
					SELECT provider, subject FROM user_identities
					WHERE provider = ANY($2) AND (idp_groups && $1 OR static_groups && $1)
					UNION
					SELECT provider, subject FROM group_assignments
					WHERE provider = ANY($2) AND subject <> '' AND group_name = ANY($1)) x`,
				c.AdminGroups, c.AdminProviders).Scan(&n)
			if err != nil {
				return err
			}
			if n == 0 {
				return auth.ErrLastAdmin
			}
		}
		if len(res.Removed) > 0 && c.Subject != "" {
			tag, err := tx.Exec(ctx, `UPDATE sessions SET groups = ARRAY(SELECT g FROM unnest(groups) g WHERE g <> ALL($3)),
				groups_checked_at = 'epoch' WHERE revoked_at IS NULL AND provider = $1 AND subject = $2`, c.Provider, c.Subject, res.Removed)
			if err != nil {
				return err
			}
			res.Sessions = tag.RowsAffected()
		}
		subject := auth.UserAuditSubject(c.Provider, c.Subject, c.Email)
		for _, g := range res.Added {
			action, data := auth.ChangeAudit(c, g, true, 0)
			if err := d.emit(ctx, tx, action, subject, c.By, c.At, data); err != nil {
				return err
			}
		}
		for _, g := range res.Removed {
			action, data := auth.ChangeAudit(c, g, false, res.Sessions)
			if err := d.emit(ctx, tx, action, subject, c.By, c.At, data); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return auth.GroupChangeResult{}, err
	}
	return res, nil
}

func (d *Directory) Events(ctx context.Context, provider, email, subject string, limit int) ([]core.AuditEvent, error) {
	keys := []string{auth.UserAuditSubject(provider, "", email)}
	if subject != "" {
		keys = append(keys, auth.UserAuditSubject(provider, subject, email))
	}
	rows, err := d.Pool.Query(ctx, `SELECT seq, at, actor, action, subject, data FROM audit_events
		WHERE subject = ANY($1) ORDER BY seq DESC LIMIT $2`, keys, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []core.AuditEvent
	for rows.Next() {
		var e core.AuditEvent
		if err := rows.Scan(&e.Seq, &e.At, &e.Actor, &e.Action, &e.Subject, &e.Data); err != nil {
			return nil, err
		}
		e.At = e.At.UTC().Truncate(time.Microsecond)
		out = append(out, e)
	}
	return out, rows.Err()
}

func (d *Directory) RequestAccess(ctx context.Context, r auth.AccessRequest, max int) error {
	return pgx.BeginFunc(ctx, d.Pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, int64(accessRequestsLock)); err != nil {
			return err
		}
		var inserted bool
		err := tx.QueryRow(ctx, `INSERT INTO access_requests (provider, subject, email, display, first_attempt_at, last_attempt_at)
			VALUES ($1, $2, $3, $4, $5, $5)
			ON CONFLICT (provider, subject) DO UPDATE SET email = EXCLUDED.email, display = EXCLUDED.display,
				last_attempt_at = EXCLUDED.last_attempt_at, attempts = access_requests.attempts + 1
			RETURNING xmax = 0`, r.Provider, r.Subject, auth.NormalizeEmail(r.Email), r.Display, r.LastAt).Scan(&inserted)
		if err != nil || !inserted {
			return err
		}
		_, err = tx.Exec(ctx, `DELETE FROM access_requests WHERE (provider, subject) IN (
			SELECT provider, subject FROM access_requests WHERE NOT (provider = $1 AND subject = $2)
			ORDER BY dismissed_at IS NULL, last_attempt_at
			LIMIT greatest((SELECT count(*) FROM access_requests) - $3, 0))`, r.Provider, r.Subject, max)
		return err
	})
}

func (d *Directory) AccessRequests(ctx context.Context, limit int) ([]auth.AccessRequest, error) {
	rows, err := d.Pool.Query(ctx, `SELECT provider, subject, email, display, first_attempt_at, last_attempt_at, attempts
		FROM access_requests WHERE dismissed_at IS NULL ORDER BY last_attempt_at DESC, provider, subject LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []auth.AccessRequest
	for rows.Next() {
		var r auth.AccessRequest
		if err := rows.Scan(&r.Provider, &r.Subject, &r.Email, &r.Display, &r.FirstAt, &r.LastAt, &r.Attempts); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (d *Directory) DismissAccess(ctx context.Context, provider, subject, by, reason string, at time.Time) error {
	return pgx.BeginFunc(ctx, d.Pool, func(tx pgx.Tx) error {
		var email string
		err := tx.QueryRow(ctx, `UPDATE access_requests SET dismissed_at = $3, dismissed_by = $4
			WHERE provider = $1 AND subject = $2 AND dismissed_at IS NULL RETURNING email`, provider, subject, at, by).Scan(&email)
		if errors.Is(err, pgx.ErrNoRows) {
			return auth.ErrAccessRequestNotFound
		}
		if err != nil {
			return err
		}
		return d.emit(ctx, tx, auth.AuditAccessDismiss, auth.UserAuditSubject(provider, subject, email), by, at,
			map[string]any{"provider": provider, "subject": subject, "email": email, "reason": reason})
	})
}
