//go:build integration

package audit_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/BlackWebWolf/yardlock/internal/audit"
	"github.com/BlackWebWolf/yardlock/internal/core"
	"github.com/BlackWebWolf/yardlock/internal/testutil"
	"github.com/BlackWebWolf/yardlock/migrations"
)

func newLog(t *testing.T) (*audit.Log, *pgxpool.Pool) {
	t.Helper()
	ctx := context.Background()
	pool, err := pgxpool.New(ctx, testutil.StartPostgres(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	names, err := fs.Glob(migrations.FS, "*.sql")
	if err != nil {
		t.Fatal(err)
	}
	sort.Strings(names)
	for _, n := range names {
		sql, err := fs.ReadFile(migrations.FS, n)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := pool.Exec(ctx, string(sql)); err != nil {
			t.Fatalf("apply %s: %v", n, err)
		}
	}
	return audit.New(pool), pool
}

func ev(i int) core.AuditEvent {
	return core.AuditEvent{
		At: time.Now(), Actor: "user:alice", Action: "request.create", Subject: fmt.Sprintf("request:%d", i),
		Data: map[string]any{"n": i, "name": "ü€😀", "nested": map[string]any{"b": 1.5, "a": []any{true, nil}}},
	}
}

func TestAppendVerifyExport(t *testing.T) {
	l, _ := newLog(t)
	ctx := context.Background()
	if err := l.Verify(ctx, 0, 0); err != nil {
		t.Fatalf("empty chain: %v", err)
	}
	var prev []byte
	for i := 1; i <= 5; i++ {
		e, err := l.Append(ctx, ev(i))
		if err != nil {
			t.Fatal(err)
		}
		if e.Seq != int64(i) || len(e.Hash) != 32 {
			t.Fatalf("event %d: %+v", i, e)
		}
		if i == 1 && !bytes.Equal(e.PrevHash, make([]byte, 32)) {
			t.Fatal("genesis prev_hash must be 32 zero bytes")
		}
		if i > 1 && !bytes.Equal(e.PrevHash, prev) {
			t.Fatal("prev_hash must equal previous hash")
		}
		prev = e.Hash
	}
	for _, r := range [][2]int64{{0, 0}, {1, 5}, {3, 0}, {2, 4}, {5, 5}} {
		if err := l.Verify(ctx, r[0], r[1]); err != nil {
			t.Fatalf("verify %v: %v", r, err)
		}
	}
	var buf bytes.Buffer
	if err := l.Export(ctx, 2, 3, &buf); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
	if len(lines) != 2 || !strings.Contains(lines[0], `"seq":2`) {
		t.Fatalf("export: %q", buf.String())
	}
}

func TestTamperDetected(t *testing.T) {
	l, pool := newLog(t)
	ctx := context.Background()
	for i := 1; i <= 5; i++ {
		if _, err := l.Append(ctx, ev(i)); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := pool.Exec(ctx, `UPDATE audit_events SET actor = 'x' WHERE seq = 3`); err == nil {
		t.Fatal("trigger must block UPDATE")
	}
	for _, stmt := range []string{
		`ALTER TABLE audit_events DISABLE TRIGGER audit_events_no_update`,
		`UPDATE audit_events SET data = '{"n": 99}' WHERE seq = 3`,
		`ALTER TABLE audit_events ENABLE TRIGGER audit_events_no_update`,
	} {
		if _, err := pool.Exec(ctx, stmt); err != nil {
			t.Fatalf("%s: %v", stmt, err)
		}
	}
	err := l.Verify(ctx, 0, 0)
	var be *audit.BrokenError
	if !errors.Is(err, core.ErrAuditChainBroken) || !errors.As(err, &be) || be.Seq != 3 {
		t.Fatalf("want broken at 3, got %v", err)
	}
	if err := l.Verify(ctx, 4, 0); err != nil {
		t.Fatalf("range after tamper: %v", err)
	}
	if err := l.Verify(ctx, 1, 2); err != nil {
		t.Fatalf("range before tamper: %v", err)
	}
}

func TestConcurrentAppend(t *testing.T) {
	l, pool := newLog(t)
	ctx := context.Background()
	const n = 20
	var wg sync.WaitGroup
	errs := make(chan error, n)
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			tx, err := pool.Begin(ctx)
			if err != nil {
				errs <- err
				return
			}
			defer func() { _ = tx.Rollback(ctx) }()
			if _, err := audit.AppendTx(ctx, tx, ev(i)); err != nil {
				errs <- err
				return
			}
			errs <- tx.Commit(ctx)
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	if err := l.Verify(ctx, 0, 0); err != nil {
		t.Fatal(err)
	}
	var count, maxSeq int64
	if err := pool.QueryRow(ctx, `SELECT count(*), max(seq) FROM audit_events`).Scan(&count, &maxSeq); err != nil {
		t.Fatal(err)
	}
	if count != n || maxSeq != n {
		t.Fatalf("count=%d max=%d", count, maxSeq)
	}
}

func TestRollbackLeavesNothing(t *testing.T) {
	l, pool := newLog(t)
	ctx := context.Background()
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := audit.AppendTx(ctx, tx, ev(1)); err != nil {
		t.Fatal(err)
	}
	if err := tx.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	var n int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM audit_events`).Scan(&n); err != nil || n != 0 {
		t.Fatalf("n=%d err=%v", n, err)
	}
	e, err := l.Append(ctx, ev(2))
	if err != nil || e.Seq != 1 {
		t.Fatalf("seq after rollback: %+v %v", e, err)
	}
	if err := l.Verify(ctx, 0, 0); err != nil {
		t.Fatal(err)
	}
}
