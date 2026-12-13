package audit

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/BlackWebWolf/yardlock/internal/core"
)

// lockKey is the fixed pg_advisory_xact_lock key serialising appends.
const lockKey int64 = 0x7961726c6f636b01

// AppendTx appends e to the chain inside tx; the chain head stays locked until tx ends.
func AppendTx(ctx context.Context, tx pgx.Tx, e core.AuditEvent) (core.AuditEvent, error) {
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, lockKey); err != nil {
		return core.AuditEvent{}, fmt.Errorf("audit lock: %w", err)
	}
	prev := genesis
	var seq int64
	err := tx.QueryRow(ctx, `SELECT seq, hash FROM audit_events ORDER BY seq DESC LIMIT 1`).Scan(&seq, &prev)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return core.AuditEvent{}, fmt.Errorf("audit head: %w", err)
	}
	if e.At.IsZero() {
		e.At = time.Now()
	}
	e.At = e.At.UTC().Truncate(time.Microsecond)
	e.Seq = seq + 1
	data, err := marshalData(e.Data)
	if err != nil {
		return core.AuditEvent{}, err
	}
	hash, err := computeHash(prev, hashedFields{
		Seq: e.Seq, At: formatAt(e.At), Actor: e.Actor, Action: e.Action, Subject: e.Subject, Data: data,
	})
	if err != nil {
		return core.AuditEvent{}, err
	}
	e.PrevHash, e.Hash = prev, hash
	_, err = tx.Exec(ctx,
		`INSERT INTO audit_events (seq, at, actor, action, subject, data, prev_hash, hash)
		 VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`,
		e.Seq, e.At, e.Actor, e.Action, e.Subject, []byte(data), e.PrevHash, e.Hash)
	if err != nil {
		return core.AuditEvent{}, fmt.Errorf("audit insert: %w", err)
	}
	return e, nil
}

// Log implements core.AuditLog on a pgx pool.
type Log struct {
	pool *pgxpool.Pool
}

var _ core.AuditLog = (*Log)(nil)

func New(pool *pgxpool.Pool) *Log { return &Log{pool: pool} }

func (l *Log) Append(ctx context.Context, e core.AuditEvent) (core.AuditEvent, error) {
	tx, err := l.pool.Begin(ctx)
	if err != nil {
		return core.AuditEvent{}, fmt.Errorf("audit begin: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	out, err := AppendTx(ctx, tx, e)
	if err != nil {
		return core.AuditEvent{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return core.AuditEvent{}, fmt.Errorf("audit commit: %w", err)
	}
	return out, nil
}

type row struct {
	core.AuditEvent
	data json.RawMessage
}

func (l *Log) scan(ctx context.Context, fromSeq, toSeq int64, fn func(row) error) error {
	if toSeq <= 0 {
		toSeq = 1<<63 - 1
	}
	rows, err := l.pool.Query(ctx,
		`SELECT seq, at, actor, action, subject, data, prev_hash, hash
		 FROM audit_events WHERE seq >= $1 AND seq <= $2 ORDER BY seq`, fromSeq, toSeq)
	if err != nil {
		return fmt.Errorf("audit query: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var r row
		if err := rows.Scan(&r.Seq, &r.At, &r.Actor, &r.Action, &r.Subject, &r.data, &r.PrevHash, &r.Hash); err != nil {
			return fmt.Errorf("audit scan: %w", err)
		}
		if err := fn(r); err != nil {
			return err
		}
	}
	return rows.Err()
}

// BrokenError is returned by Verify; it wraps core.ErrAuditChainBroken.
type BrokenError struct {
	Seq    int64
	Reason string
}

func (e *BrokenError) Error() string {
	return fmt.Sprintf("seq %d: %s: %s", e.Seq, e.Reason, core.ErrAuditChainBroken)
}

func (e *BrokenError) Unwrap() error { return core.ErrAuditChainBroken }

func (l *Log) Verify(ctx context.Context, fromSeq, toSeq int64) error {
	if fromSeq < 1 {
		fromSeq = 1
	}
	prev := genesis
	if fromSeq > 1 {
		err := l.pool.QueryRow(ctx, `SELECT hash FROM audit_events WHERE seq = $1`, fromSeq-1).Scan(&prev)
		if errors.Is(err, pgx.ErrNoRows) {
			// Without its predecessor the first row could carry any prev_hash (F14).
			return &BrokenError{Seq: fromSeq - 1, Reason: "missing predecessor"}
		} else if err != nil {
			return fmt.Errorf("audit predecessor: %w", err)
		}
	}
	next := fromSeq
	err := l.scan(ctx, fromSeq, toSeq, func(r row) error {
		if r.Seq != next {
			return &BrokenError{Seq: next, Reason: "missing event"}
		}
		if !bytes.Equal(r.PrevHash, prev) {
			return &BrokenError{Seq: r.Seq, Reason: "prev_hash mismatch"}
		}
		want, err := computeHash(r.PrevHash, hashedFields{
			Seq: r.Seq, At: formatAt(r.At), Actor: r.Actor, Action: r.Action, Subject: r.Subject, Data: r.data,
		})
		if err != nil {
			return &BrokenError{Seq: r.Seq, Reason: err.Error()}
		}
		if !bytes.Equal(want, r.Hash) {
			return &BrokenError{Seq: r.Seq, Reason: "hash mismatch"}
		}
		prev, next = r.Hash, r.Seq+1
		return nil
	})
	if err != nil {
		return err
	}
	if next == fromSeq && fromSeq > 1 {
		var n int64
		if err := l.pool.QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE seq > $1`, fromSeq).Scan(&n); err != nil {
			return fmt.Errorf("audit count: %w", err)
		}
		if n > 0 {
			return &BrokenError{Seq: fromSeq, Reason: "missing event"}
		}
	}
	return nil
}

type exportLine struct {
	Seq      int64           `json:"seq"`
	At       string          `json:"at"`
	Actor    string          `json:"actor"`
	Action   string          `json:"action"`
	Subject  string          `json:"subject"`
	Data     json.RawMessage `json:"data"`
	PrevHash string          `json:"prev_hash"`
	Hash     string          `json:"hash"`
}

func (l *Log) Export(ctx context.Context, fromSeq, toSeq int64, w io.Writer) error {
	enc := json.NewEncoder(w)
	return l.scan(ctx, fromSeq, toSeq, func(r row) error {
		return enc.Encode(exportLine{
			Seq: r.Seq, At: formatAt(r.At), Actor: r.Actor, Action: r.Action, Subject: r.Subject,
			Data: r.data, PrevHash: hex.EncodeToString(r.PrevHash), Hash: hex.EncodeToString(r.Hash),
		})
	})
}
