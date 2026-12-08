//go:build integration

package audit_test

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/BlackWebWolf/yardlock/internal/audit"
	"github.com/BlackWebWolf/yardlock/internal/core"
)

// rewriteChain is the F14 attacker: DB owner access, no anchor key. It changes the actor of seq
// and recomputes every hash from there so that the chain still verifies on its own.
func rewriteChain(t *testing.T, pool *pgxpool.Pool, seq int64) {
	t.Helper()
	ctx := context.Background()
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `ALTER TABLE audit_events DISABLE TRIGGER audit_events_no_update`); err != nil {
		t.Fatal(err)
	}
	var prev []byte
	if err := tx.QueryRow(ctx, `SELECT hash FROM audit_events WHERE seq = $1`, seq-1).Scan(&prev); err != nil {
		t.Fatal(err)
	}
	rows, err := tx.Query(ctx, `SELECT seq, at, actor, action, subject, data FROM audit_events WHERE seq >= $1 ORDER BY seq`, seq)
	if err != nil {
		t.Fatal(err)
	}
	type rec struct {
		Seq     int64           `json:"seq"`
		At      string          `json:"at"`
		Actor   string          `json:"actor"`
		Action  string          `json:"action"`
		Subject string          `json:"subject"`
		Data    json.RawMessage `json:"data"`
	}
	var recs []rec
	for rows.Next() {
		var r rec
		var at time.Time
		if err := rows.Scan(&r.Seq, &at, &r.Actor, &r.Action, &r.Subject, &r.Data); err != nil {
			t.Fatal(err)
		}
		r.At = at.UTC().Format(time.RFC3339Nano)
		recs = append(recs, r)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	recs[0].Actor = "user:mallory"
	for _, r := range recs {
		canon, err := audit.Canonicalize(r)
		if err != nil {
			t.Fatal(err)
		}
		h := sha256.Sum256(append(append([]byte{}, prev...), canon...))
		if _, err := tx.Exec(ctx, `UPDATE audit_events SET actor = $2, prev_hash = $3, hash = $4 WHERE seq = $1`,
			r.Seq, r.Actor, prev, h[:]); err != nil {
			t.Fatal(err)
		}
		prev = h[:]
	}
	if _, err := tx.Exec(ctx, `ALTER TABLE audit_events ENABLE TRIGGER audit_events_no_update`); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
}

func TestAnchorDetectsRecomputedChain(t *testing.T) {
	l, pool := newLog(t)
	ctx := context.Background()
	_, key, _ := ed25519.GenerateKey(nil)
	trusted, err := audit.TrustedKeys([]string{hex.EncodeToString(key.Public().(ed25519.PublicKey))})
	if err != nil {
		t.Fatal(err)
	}
	store := audit.DirAnchors(t.TempDir())

	if _, wrote, err := l.WriteAnchor(ctx, store, key, trusted, time.Now()); err != nil || wrote {
		t.Fatalf("empty chain: wrote=%v err=%v", wrote, err)
	}
	for i := range 5 {
		if _, err := l.Append(ctx, ev(i)); err != nil {
			t.Fatal(err)
		}
	}
	a, wrote, err := l.WriteAnchor(ctx, store, key, trusted, time.Now())
	if err != nil || !wrote || a.Seq != 5 {
		t.Fatalf("anchor: %+v wrote=%v err=%v", a, wrote, err)
	}
	if _, wrote, err := l.WriteAnchor(ctx, store, key, trusted, time.Now()); err != nil || wrote {
		t.Fatalf("unchanged head: wrote=%v err=%v", wrote, err)
	}
	for i := range 2 {
		if _, err := l.Append(ctx, ev(10+i)); err != nil {
			t.Fatal(err)
		}
	}
	anchors, err := audit.LoadAnchors(ctx, store, trusted)
	if err != nil || len(anchors) != 1 {
		t.Fatalf("load: %v %v", anchors, err)
	}
	rep, err := l.VerifyAnchors(ctx, anchors)
	if err != nil || rep.Head != 7 || rep.AnchoredTo != 5 {
		t.Fatalf("verify: %+v %v", rep, err)
	}

	rewriteChain(t, pool, 3)
	if err := l.Verify(ctx, 1, 0); err != nil {
		t.Fatalf("the rewritten chain must still verify on its own: %v", err)
	}
	_, err = l.VerifyAnchors(ctx, anchors)
	var be *audit.BrokenError
	if !errors.As(err, &be) || be.Seq != 5 || !strings.Contains(be.Reason, "rewritten") {
		t.Fatalf("want anchor mismatch at 5, got %v", err)
	}
	if _, _, err := l.WriteAnchor(ctx, store, key, trusted, time.Now()); !errors.Is(err, core.ErrAuditChainBroken) {
		t.Fatalf("anchoring a rewritten chain must fail, got %v", err)
	}
}

func TestAnchorDetectsTruncation(t *testing.T) {
	l, pool := newLog(t)
	ctx := context.Background()
	_, key, _ := ed25519.GenerateKey(nil)
	store := audit.DirAnchors(t.TempDir())
	for i := range 4 {
		if _, err := l.Append(ctx, ev(i)); err != nil {
			t.Fatal(err)
		}
	}
	if _, _, err := l.WriteAnchor(ctx, store, key, nil, time.Now()); err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{
		`ALTER TABLE audit_events DISABLE TRIGGER audit_events_no_update`,
		`DELETE FROM audit_events WHERE seq >= 3`,
	} {
		if _, err := pool.Exec(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	trusted, _ := audit.TrustedKeys([]string{hex.EncodeToString(key.Public().(ed25519.PublicKey))})
	anchors, err := audit.LoadAnchors(ctx, store, trusted)
	if err != nil {
		t.Fatal(err)
	}
	_, err = l.VerifyAnchors(ctx, anchors)
	var be *audit.BrokenError
	if !errors.As(err, &be) || be.Seq != 4 || !strings.Contains(be.Reason, "truncated") {
		t.Fatalf("want truncation at 4, got %v", err)
	}
	// Verify from the middle needs the predecessor row.
	if err := l.Verify(ctx, 4, 0); !errors.As(err, &be) || be.Seq != 3 {
		t.Fatalf("missing predecessor: %v", err)
	}
}

func TestAnchorRejectsUntrustedOrForged(t *testing.T) {
	_, key, _ := ed25519.GenerateKey(nil)
	_, other, _ := ed25519.GenerateKey(nil)
	a, err := audit.SignAnchor(key, 3, make([]byte, 32), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(a)
	trusted, _ := audit.TrustedKeys([]string{hex.EncodeToString(key.Public().(ed25519.PublicKey))})
	if _, err := audit.ParseAnchor(b, trusted); err != nil {
		t.Fatal(err)
	}
	otherTrusted, _ := audit.TrustedKeys([]string{hex.EncodeToString(other.Public().(ed25519.PublicKey))})
	if _, err := audit.ParseAnchor(b, otherTrusted); err == nil {
		t.Fatal("untrusted key accepted")
	}
	a.Seq = 4
	b, _ = json.Marshal(a)
	if _, err := audit.ParseAnchor(b, trusted); err == nil {
		t.Fatal("altered anchor accepted")
	}
}
