// Package pgsession is the PostgreSQL auth.SessionStore. Every state change that ends sessions is audited
// in the same transaction, so a revocation without its audit event cannot commit.
package pgsession

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/BlackWebWolf/yardlock/internal/auth"
	"github.com/BlackWebWolf/yardlock/internal/core"
)

// AuditAppender appends an audit event inside the caller's transaction (audit.AppendTx).
type AuditAppender func(ctx context.Context, tx pgx.Tx, e core.AuditEvent) (core.AuditEvent, error)

// Store uses the gateway role for everything but DeleteExpired, which the jobs role runs.
type Store struct {
	Pool  *pgxpool.Pool
	Audit AuditAppender
}

var _ auth.SessionStore = (*Store)(nil)

func (s *Store) emit(ctx context.Context, tx pgx.Tx, ev auth.SessionEvent, subject string, data map[string]any) error {
	if s.Audit == nil {
		return nil
	}
	if ev.Reason != "" {
		data["reason"] = ev.Reason
	}
	_, err := s.Audit(ctx, tx, core.AuditEvent{At: ev.At, Actor: ev.Actor, Action: ev.Action, Subject: "session:" + subject, Data: data})
	if err != nil {
		return fmt.Errorf("audit %s: %w", ev.Action, err)
	}
	return nil
}

func (s *Store) Create(ctx context.Context, r auth.SessionRecord) error {
	return pgx.BeginFunc(ctx, s.Pool, func(tx pgx.Tx) error {
		groups := r.Groups
		if groups == nil {
			groups = []string{}
		}
		provider := r.Provider
		if provider == "" {
			provider = auth.DefaultProvider
		}
		_, err := tx.Exec(ctx, `INSERT INTO sessions (id_hash, provider, subject, display, groups, refresh_token_enc, user_agent,
			created_at, last_seen_at, expires_at, groups_checked_at, groups_verified_at)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)`,
			r.IDHash, provider, r.Subject, r.Display, groups, r.RefreshEnc, r.UserAgent,
			r.CreatedAt, r.LastSeenAt, r.ExpiresAt, r.GroupsCheckedAt, r.GroupsVerifiedAt)
		if err != nil {
			return err
		}
		return s.emit(ctx, tx, auth.SessionEvent{Action: auth.AuditSessionLogin, Actor: r.Subject, At: r.CreatedAt}, r.Subject,
			map[string]any{"provider": provider, "groups": groups, "expires_at": r.ExpiresAt.UTC().Format(time.RFC3339)})
	})
}

func (s *Store) Get(ctx context.Context, idHash []byte) (auth.SessionRecord, error) {
	var r auth.SessionRecord
	err := s.Pool.QueryRow(ctx, `SELECT id_hash, provider, subject, display, groups, refresh_token_enc, user_agent, created_at,
		last_seen_at, expires_at, groups_checked_at, groups_verified_at, revoked_at FROM sessions WHERE id_hash = $1`, idHash).
		Scan(&r.IDHash, &r.Provider, &r.Subject, &r.Display, &r.Groups, &r.RefreshEnc, &r.UserAgent, &r.CreatedAt,
			&r.LastSeenAt, &r.ExpiresAt, &r.GroupsCheckedAt, &r.GroupsVerifiedAt, &r.RevokedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return auth.SessionRecord{}, auth.ErrSessionNotFound
	}
	return r, err
}

func (s *Store) Touch(ctx context.Context, idHash []byte, at time.Time) error {
	_, err := s.Pool.Exec(ctx, `UPDATE sessions SET last_seen_at = $2 WHERE id_hash = $1 AND revoked_at IS NULL`, idHash, at)
	return err
}

func (s *Store) ClaimRecheck(ctx context.Context, idHash []byte, old, at time.Time) (bool, error) {
	tag, err := s.Pool.Exec(ctx, `UPDATE sessions SET groups_checked_at = $3
		WHERE id_hash = $1 AND groups_checked_at = $2 AND revoked_at IS NULL`, idHash, old, at)
	return tag.RowsAffected() == 1, err
}

func (s *Store) SetGroups(ctx context.Context, idHash []byte, groups []string, refreshEnc []byte, at time.Time) error {
	if groups == nil {
		groups = []string{}
	}
	_, err := s.Pool.Exec(ctx, `UPDATE sessions SET refresh_token_enc = $3,
		groups = CASE WHEN groups_checked_at = $4 THEN $2 ELSE groups END,
		groups_verified_at = CASE WHEN groups_checked_at = $4 THEN $4 ELSE groups_verified_at END
		WHERE id_hash = $1 AND revoked_at IS NULL`, idHash, groups, refreshEnc, at)
	return err
}

func (s *Store) Revoke(ctx context.Context, idHash []byte, ev auth.SessionEvent) (bool, error) {
	revoked := false
	err := pgx.BeginFunc(ctx, s.Pool, func(tx pgx.Tx) error {
		var subject string
		err := tx.QueryRow(ctx, `UPDATE sessions SET revoked_at = $2, revoked_by = $3, revoke_reason = $4
			WHERE id_hash = $1 AND revoked_at IS NULL RETURNING subject`, idHash, ev.At, ev.Actor, ev.Reason).Scan(&subject)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		revoked = true
		return s.emit(ctx, tx, ev, subject, map[string]any{"sessions": 1})
	})
	return revoked, err
}

func (s *Store) RevokeSubject(ctx context.Context, subject string, ev auth.SessionEvent) (int, error) {
	var n int
	err := pgx.BeginFunc(ctx, s.Pool, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `UPDATE sessions SET revoked_at = $2, revoked_by = $3, revoke_reason = $4
			WHERE subject = $1 AND revoked_at IS NULL AND expires_at > $2`, subject, ev.At, ev.Actor, ev.Reason)
		if err != nil {
			return err
		}
		n = int(tag.RowsAffected())
		return s.emit(ctx, tx, ev, subject, map[string]any{"sessions": n})
	})
	return n, err
}

func (s *Store) ListActive(ctx context.Context, subject string, now time.Time, idle time.Duration) ([]auth.SessionRecord, error) {
	rows, err := s.Pool.Query(ctx, `SELECT id_hash, subject, display, groups, user_agent, created_at, last_seen_at, expires_at
		FROM sessions WHERE subject = $1 AND revoked_at IS NULL AND expires_at > $2 AND last_seen_at > $3
		ORDER BY created_at DESC LIMIT 100`, subject, now, now.Add(-idle))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []auth.SessionRecord
	for rows.Next() {
		var r auth.SessionRecord
		if err := rows.Scan(&r.IDHash, &r.Subject, &r.Display, &r.Groups, &r.UserAgent, &r.CreatedAt, &r.LastSeenAt, &r.ExpiresAt); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *Store) DeleteExpired(ctx context.Context, now time.Time, idle time.Duration) (int64, error) {
	tag, err := s.Pool.Exec(ctx, `DELETE FROM sessions WHERE revoked_at IS NOT NULL OR expires_at <= $1 OR last_seen_at <= $2`,
		now, now.Add(-idle))
	return tag.RowsAffected(), err
}
