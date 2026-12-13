// Package catalog implements core.Catalog on PostgreSQL.
package catalog

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/BlackWebWolf/yardlock/internal/core"
)

// AuditAppender appends an audit event inside the caller's transaction (audit.AppendTx).
type AuditAppender func(ctx context.Context, tx pgx.Tx, e core.AuditEvent) (core.AuditEvent, error)

type Option func(*Catalog)

func WithAudit(a AuditAppender) Option { return func(c *Catalog) { c.audit = a } }

func WithClock(now func() time.Time) Option { return func(c *Catalog) { c.now = now } }

// WithQueue lets Decide enqueue the blob promotion job in its transaction. Without a queue, approvals
// never set Version.BlobsPending: nothing would clear it.
func WithQueue(q core.Queue) Option { return func(c *Catalog) { c.queue = q } }

// WithScanGate makes Decide refuse a person's approval of a version no check has reported on since it was
// requested (core.ErrScansMissing) unless DecideInput.OverrideScans is set.
func WithScanGate() Option { return func(c *Catalog) { c.scanGate = true } }

type Catalog struct {
	pool     *pgxpool.Pool
	audit    AuditAppender
	queue    core.Queue
	now      func() time.Time
	scanGate bool
}

var (
	_ core.Catalog      = (*Catalog)(nil)
	_ core.ApprovalFlow = (*Catalog)(nil)
	_ core.AutoDecider  = (*Catalog)(nil)
)

func New(pool *pgxpool.Pool, opts ...Option) *Catalog {
	c := &Catalog{pool: pool, now: time.Now}
	for _, o := range opts {
		o(c)
	}
	return c
}

type querier interface {
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

func (c *Catalog) inTx(ctx context.Context, fn func(tx pgx.Tx) error) error {
	return mapErr(pgx.BeginFunc(ctx, c.pool, fn))
}

func (c *Catalog) emit(ctx context.Context, tx pgx.Tx, at time.Time, actor, action, subject string, data map[string]any) error {
	if c.audit == nil {
		return nil
	}
	if data == nil {
		data = map[string]any{}
	}
	if _, err := c.audit(ctx, tx, core.AuditEvent{At: at, Actor: actor, Action: action, Subject: subject, Data: data}); err != nil {
		return fmt.Errorf("audit %s: %w", action, err)
	}
	return nil
}

func mapErr(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, pgx.ErrNoRows) {
		return core.ErrNotFound
	}
	var pe *pgconn.PgError
	if errors.As(err, &pe) {
		switch {
		case pe.Code == "23505":
			return fmt.Errorf("%w: %s", core.ErrAlreadyExists, pe.ConstraintName)
		case pe.Code == "23503":
			return fmt.Errorf("%w: %s", core.ErrNotFound, pe.ConstraintName)
		case pe.Code == "23514" && strings.Contains(pe.Message, "is pinned"):
			return core.ErrDigestMismatch
		case pe.Code == "23514" || pe.Code == "23502":
			return fmt.Errorf("%w: %s", core.ErrInvalid, pe.Message)
		}
	}
	return err
}

func invalid(format string, args ...any) error {
	return fmt.Errorf("%w: %s", core.ErrInvalid, fmt.Sprintf(format, args...))
}

const (
	defaultLimit = 50
	maxLimit     = 500
)

func pageLimit(p core.Page) int {
	switch {
	case p.Limit <= 0:
		return defaultLimit
	case p.Limit > maxLimit:
		return maxLimit
	}
	return p.Limit
}

func encodeCursor(id int64) string {
	return base64.RawURLEncoding.EncodeToString([]byte("v1:" + strconv.FormatInt(id, 10)))
}

// decodeCursor returns ok=false for the first page.
func decodeCursor(s string) (id int64, ok bool, err error) {
	if s == "" {
		return 0, false, nil
	}
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		return 0, false, invalid("cursor")
	}
	rest, found := strings.CutPrefix(string(b), "v1:")
	if !found {
		return 0, false, invalid("cursor")
	}
	id, err = strconv.ParseInt(rest, 10, 64)
	if err != nil || id < 0 {
		return 0, false, invalid("cursor")
	}
	return id, true, nil
}

func nullable[T comparable](v T) *T {
	var zero T
	if v == zero {
		return nil
	}
	return &v
}

func orNow(t, now time.Time) time.Time {
	if t.IsZero() {
		return now
	}
	return t.UTC()
}

func deciderKind(k core.PrincipalKind) string {
	if k == "" {
		return string(core.PrincipalUser)
	}
	return string(k)
}
