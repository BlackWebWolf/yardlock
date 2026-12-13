package pgsession

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/BlackWebWolf/yardlock/internal/auth"
	"github.com/BlackWebWolf/yardlock/internal/core"
)

// Tokens is the PostgreSQL auth.PersonalTokenStore (api_tokens). Creates and revocations commit with their
// hash-chained audit event.
type Tokens struct {
	Pool  *pgxpool.Pool
	Audit AuditAppender
}

var _ auth.PersonalTokenStore = (*Tokens)(nil)

const tokenCols = `t.id, t.prefix, t.provider, t.subject, t.display, t.name, t.created_at, t.expires_at, t.last_used_at,
	t.revoked_at, COALESCE(t.revoked_by, '')`

func scanToken(row pgx.Row, extra ...any) (auth.PersonalToken, error) {
	var t auth.PersonalToken
	dst := append([]any{&t.ID, &t.Prefix, &t.Provider, &t.Subject, &t.Display, &t.Name, &t.CreatedAt, &t.ExpiresAt,
		&t.LastUsedAt, &t.RevokedAt, &t.RevokedBy}, extra...)
	err := row.Scan(dst...)
	return t, err
}

func (s *Tokens) emit(ctx context.Context, tx pgx.Tx, ev auth.TokenEvent, t auth.PersonalToken) error {
	if s.Audit == nil {
		return nil
	}
	data := map[string]any{"owner": t.Subject, "name": t.Name, "prefix": t.Prefix, "expires_at": t.ExpiresAt.UTC().Format(time.RFC3339)}
	if ev.Reason != "" {
		data["reason"] = ev.Reason
	}
	_, err := s.Audit(ctx, tx, core.AuditEvent{At: ev.At, Actor: ev.Actor, Action: ev.Action, Subject: fmt.Sprintf("api_token:%d", t.ID), Data: data})
	if err != nil {
		return fmt.Errorf("audit %s: %w", ev.Action, err)
	}
	return nil
}

func (s *Tokens) Create(ctx context.Context, t auth.PersonalToken, maxActive int, ev auth.TokenEvent) (auth.PersonalToken, error) {
	err := pgx.BeginFunc(ctx, s.Pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('api_tokens:' || $1, 0))`, t.Subject); err != nil {
			return err
		}
		var n int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM api_tokens WHERE subject = $1 AND revoked_at IS NULL AND expires_at > $2`,
			t.Subject, ev.At).Scan(&n); err != nil {
			return err
		}
		if n >= maxActive {
			return auth.ErrTooManyTokens
		}
		err := tx.QueryRow(ctx, `INSERT INTO api_tokens (token_hash, prefix, provider, subject, display, name, created_at, expires_at)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8) RETURNING id`,
			t.Hash[:], t.Prefix, t.Provider, t.Subject, t.Display, t.Name, t.CreatedAt, t.ExpiresAt).Scan(&t.ID)
		if err != nil {
			return err
		}
		return s.emit(ctx, tx, ev, t)
	})
	if err != nil {
		return auth.PersonalToken{}, err
	}
	return t, nil
}

func (s *Tokens) Owner(ctx context.Context, h [sha256.Size]byte) (auth.TokenOwner, error) {
	var o auth.TokenOwner
	var err error
	o.Token, err = scanToken(s.Pool.QueryRow(ctx, `SELECT `+tokenCols+`, u.subject IS NOT NULL, COALESCE(u.email, ''),
			COALESCE(u.email_verified, false), COALESCE(u.idp_groups, '{}'),
			ARRAY(SELECT DISTINCT a.group_name FROM group_assignments a WHERE a.provider = t.provider
				AND (a.subject = t.subject OR (a.subject = '' AND u.email_verified AND u.email <> '' AND a.email = u.email))
				ORDER BY 1)
		FROM api_tokens t LEFT JOIN user_identities u ON u.provider = t.provider AND u.subject = t.subject
		WHERE t.token_hash = $1`, h[:]), &o.Known, &o.Email, &o.EmailVerified, &o.IdPGroups, &o.Assigned)
	if errors.Is(err, pgx.ErrNoRows) {
		return auth.TokenOwner{}, auth.ErrTokenNotFound
	}
	return o, err
}

func (s *Tokens) Touch(ctx context.Context, id int64, at time.Time) error {
	_, err := s.Pool.Exec(ctx, `UPDATE api_tokens SET last_used_at = $2
		WHERE id = $1 AND revoked_at IS NULL AND (last_used_at IS NULL OR last_used_at < $3)`, id, at, at.Add(-time.Minute))
	return err
}

func (s *Tokens) List(ctx context.Context, subject string, now time.Time, limit int) ([]auth.PersonalToken, error) {
	rows, err := s.Pool.Query(ctx, `SELECT `+tokenCols+` FROM api_tokens t
		WHERE t.revoked_at IS NULL AND (($1 <> '' AND t.subject = $1) OR ($1 = '' AND t.expires_at > $2))
		ORDER BY t.created_at DESC, t.id DESC LIMIT $3`, subject, now, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []auth.PersonalToken
	for rows.Next() {
		t, err := scanToken(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

func (s *Tokens) Revoke(ctx context.Context, id int64, subject string, ev auth.TokenEvent) (auth.PersonalToken, error) {
	var t auth.PersonalToken
	err := pgx.BeginFunc(ctx, s.Pool, func(tx pgx.Tx) error {
		var err error
		t, err = scanToken(tx.QueryRow(ctx, `UPDATE api_tokens t SET revoked_at = $3, revoked_by = $4, revoke_reason = $5
			WHERE t.id = $1 AND t.revoked_at IS NULL AND ($2 = '' OR t.subject = $2) RETURNING `+tokenCols,
			id, subject, ev.At, ev.Actor, ev.Reason))
		if errors.Is(err, pgx.ErrNoRows) {
			return auth.ErrTokenNotFound
		}
		if err != nil {
			return err
		}
		return s.emit(ctx, tx, ev, t)
	})
	if err != nil {
		return auth.PersonalToken{}, err
	}
	return t, nil
}
