package pgsession

import (
	"context"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/BlackWebWolf/yardlock/internal/auth"
	"github.com/BlackWebWolf/yardlock/internal/core"
)

// Directory is the PostgreSQL auth.Directory (user_identities, group_assignments). Assignment changes and
// their hash-chained audit event commit together; a removal also strips the group from the user's live
// sessions and forces their re-check in the same transaction.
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

func (d *Directory) Seen(ctx context.Context, u auth.UserSeen) ([]string, error) {
	email := auth.NormalizeEmail(u.Email)
	_, err := d.Pool.Exec(ctx, `INSERT INTO user_identities (provider, subject, email, email_verified, display, idp_groups,
		static_groups, first_seen_at, last_seen_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $8)
		ON CONFLICT (provider, subject) DO UPDATE SET email = EXCLUDED.email, email_verified = EXCLUDED.email_verified,
		display = EXCLUDED.display, idp_groups = EXCLUDED.idp_groups, static_groups = EXCLUDED.static_groups,
		last_seen_at = EXCLUDED.last_seen_at`,
		u.Provider, u.Subject, email, u.EmailVerified, u.Display, nonNil(u.IdPGroups), nonNil(u.StaticGroups), u.At)
	if err != nil {
		return nil, err
	}
	if !u.EmailVerified || email == "" {
		return nil, nil
	}
	rows, err := d.Pool.Query(ctx, `SELECT group_name FROM group_assignments WHERE provider = $1 AND email = $2 ORDER BY group_name`,
		u.Provider, email)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[string])
}

func (d *Directory) assignments(ctx context.Context, q pgx.Tx, keys [][2]string) (map[[2]string][]auth.GroupAssignment, error) {
	out := map[[2]string][]auth.GroupAssignment{}
	if len(keys) == 0 {
		return out, nil
	}
	var provs, emails []string
	for _, k := range keys {
		provs, emails = append(provs, k[0]), append(emails, k[1])
	}
	query := `SELECT provider, email, group_name, assigned_by, assigned_at, reason FROM group_assignments
		WHERE (provider, email) IN (SELECT * FROM unnest($1::text[], $2::text[])) ORDER BY group_name`
	var rows pgx.Rows
	var err error
	if q != nil {
		rows, err = q.Query(ctx, query, provs, emails)
	} else {
		rows, err = d.Pool.Query(ctx, query, provs, emails)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var a auth.GroupAssignment
		if err := rows.Scan(&a.Provider, &a.Email, &a.Group, &a.By, &a.At, &a.Reason); err != nil {
			return nil, err
		}
		k := [2]string{a.Provider, a.Email}
		out[k] = append(out[k], a)
	}
	return out, rows.Err()
}

func likeEscape(s string) string {
	return strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(strings.ToLower(s))
}

// Users lists identities and pending assignees whose email or display name contains query.
func (d *Directory) Users(ctx context.Context, query string, limit int) ([]auth.DirectoryUser, error) {
	pat := "%" + likeEscape(query) + "%"
	rows, err := d.Pool.Query(ctx, `
		SELECT provider, subject, email, email_verified, display, idp_groups, static_groups, last_seen_at
		FROM user_identities WHERE lower(email || ' ' || display) LIKE $1
		UNION ALL
		SELECT DISTINCT a.provider, '', a.email, false, '', '{}'::text[], '{}'::text[], NULL::timestamptz
		FROM group_assignments a
		WHERE a.email LIKE $1 AND NOT EXISTS (
			SELECT 1 FROM user_identities u WHERE u.provider = a.provider AND u.email = a.email AND u.email_verified)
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
	var keys [][2]string
	for _, u := range users {
		if u.Subject == "" || u.EmailVerified {
			keys = append(keys, [2]string{u.Provider, u.Email})
		}
	}
	as, err := d.assignments(ctx, nil, slices.Compact(keys))
	if err != nil {
		return nil, err
	}
	for i, u := range users {
		if u.Subject == "" || u.EmailVerified {
			users[i].Assignments = as[[2]string{u.Provider, u.Email}]
		}
	}
	return users, nil
}

func (d *Directory) Identity(ctx context.Context, subject string) (string, string, bool, error) {
	var provider, email string
	err := d.Pool.QueryRow(ctx, `SELECT provider, email FROM user_identities WHERE subject = $1 ORDER BY last_seen_at DESC LIMIT 1`,
		subject).Scan(&provider, &email)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", "", false, nil
	}
	return provider, email, err == nil, err
}

func (d *Directory) emit(ctx context.Context, tx pgx.Tx, action string, a auth.GroupAssignment, sessions int64) error {
	if d.Audit == nil {
		return nil
	}
	_, err := d.Audit(ctx, tx, core.AuditEvent{
		At: a.At, Actor: a.By, Action: action, Subject: auth.UserAuditSubject(a.Provider, a.Email),
		Data: map[string]any{"provider": a.Provider, "email": a.Email, "group": a.Group, "reason": a.Reason, "sessions": sessions},
	})
	return err
}

func (d *Directory) Assign(ctx context.Context, a auth.GroupAssignment) (bool, error) {
	added := false
	err := pgx.BeginFunc(ctx, d.Pool, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `INSERT INTO group_assignments (provider, email, group_name, assigned_by, assigned_at, reason)
			VALUES ($1, $2, $3, $4, $5, $6) ON CONFLICT DO NOTHING`, a.Provider, a.Email, a.Group, a.By, a.At, a.Reason)
		if err != nil || tag.RowsAffected() == 0 {
			return err
		}
		added = true
		return d.emit(ctx, tx, auth.AuditGroupAssign, a, 0)
	})
	return added, err
}

func (d *Directory) Unassign(ctx context.Context, a auth.GroupAssignment) error {
	return pgx.BeginFunc(ctx, d.Pool, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `DELETE FROM group_assignments WHERE provider = $1 AND email = $2 AND group_name = $3`,
			a.Provider, a.Email, a.Group)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return auth.ErrAssignmentNotFound
		}
		tag, err = tx.Exec(ctx, `UPDATE sessions SET groups = array_remove(groups, $3), groups_checked_at = 'epoch'
			WHERE revoked_at IS NULL AND provider = $1 AND subject IN (
				SELECT subject FROM user_identities WHERE provider = $1 AND email = $2)`, a.Provider, a.Email, a.Group)
		if err != nil {
			return err
		}
		return d.emit(ctx, tx, auth.AuditGroupRemove, a, tag.RowsAffected())
	})
}

func (d *Directory) Events(ctx context.Context, provider, email string, limit int) ([]core.AuditEvent, error) {
	rows, err := d.Pool.Query(ctx, `SELECT seq, at, actor, action, subject, data FROM audit_events
		WHERE subject = $1 ORDER BY seq DESC LIMIT $2`, auth.UserAuditSubject(provider, email), limit)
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
