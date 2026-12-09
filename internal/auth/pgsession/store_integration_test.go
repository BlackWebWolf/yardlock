//go:build integration

package pgsession_test

import (
	"context"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/BlackWebWolf/yardlock/internal/audit"
	"github.com/BlackWebWolf/yardlock/internal/auth"
	"github.com/BlackWebWolf/yardlock/internal/auth/pgsession"
	"github.com/BlackWebWolf/yardlock/internal/catalog"
	"github.com/BlackWebWolf/yardlock/internal/core"
	"github.com/BlackWebWolf/yardlock/internal/queue"
	"github.com/BlackWebWolf/yardlock/internal/testutil"
)

var ctx = context.Background()

var roles = catalog.Roles{Gateway: "s_gateway", Jobs: "s_jobs", Scan: "s_scan", Audit: "s_audit",
	Passwords: map[string]string{"s_gateway": "gw", "s_jobs": "jobs", "s_scan": "scan", "s_audit": "audit"}}

func pool(t *testing.T, dsn, role string) *pgxpool.Pool {
	t.Helper()
	u, err := url.Parse(dsn)
	if err != nil {
		t.Fatal(err)
	}
	u.User = url.UserPassword(role, roles.Passwords[role])
	p, err := pgxpool.New(ctx, u.String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(p.Close)
	return p
}

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *clock) advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

type env struct {
	owner, gw, jobs *pgxpool.Pool
	store           *pgsession.Store
	sm              *auth.SessionManager
	clock           *clock
}

func setup(t *testing.T) *env {
	t.Helper()
	dsn := testutil.StartPostgres(t)
	owner, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(owner.Close)
	for _, err := range []error{catalog.Migrate(ctx, owner), queue.Migrate(ctx, owner), catalog.EnsureRoles(ctx, owner, roles)} {
		if err != nil {
			t.Fatal(err)
		}
	}
	e := &env{owner: owner, gw: pool(t, dsn, roles.Gateway), jobs: pool(t, dsn, roles.Jobs), clock: &clock{t: time.Now().UTC()}}
	e.store = &pgsession.Store{Pool: e.gw, Audit: audit.AppendTx}
	e.sm, err = auth.NewSessionManager(e.store, make([]byte, 32), 12*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	e.sm.Now = e.clock.now
	return e
}

func (e *env) actions(t *testing.T) []string {
	t.Helper()
	rows, err := e.owner.Query(ctx, `SELECT action FROM audit_events ORDER BY seq`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var a string
		if err := rows.Scan(&a); err != nil {
			t.Fatal(err)
		}
		out = append(out, a)
	}
	return out
}

func TestRevokedSessionRejectedAndAudited(t *testing.T) {
	e := setup(t)
	a, _ := e.sm.Issue(ctx, core.Principal{Subject: "oidc:a", Groups: []string{"dev"}}, "rt", "firefox")
	b, _ := e.sm.Issue(ctx, core.Principal{Subject: "oidc:a"}, "rt", "curl")
	other, _ := e.sm.Issue(ctx, core.Principal{Subject: "oidc:b"}, "rt", "")
	for _, v := range []string{a, b, other} {
		if _, err := e.sm.Resolve(ctx, v); err != nil {
			t.Fatal(err)
		}
	}
	n, err := e.store.RevokeSubject(ctx, "oidc:a", auth.SessionEvent{Action: auth.AuditSessionAdmin, Actor: "oidc:root", Reason: "test", At: e.clock.now()})
	if err != nil || n != 2 {
		t.Fatalf("revoked %d, %v", n, err)
	}
	for _, v := range []string{a, b} {
		if _, err := e.sm.Resolve(ctx, v); err != auth.ErrInvalidToken {
			t.Fatalf("revoked session accepted: %v", err)
		}
	}
	if _, err := e.sm.Resolve(ctx, other); err != nil {
		t.Fatalf("unrelated session revoked: %v", err)
	}
	if got := strings.Join(e.actions(t), ","); got != "session.login,session.login,session.login,session.admin_revoke" {
		t.Fatalf("audit actions %s", got)
	}
	if err := audit.New(e.gw).Verify(ctx, 1, 0); err != nil {
		t.Fatal(err)
	}
	var data string
	if err := e.owner.QueryRow(ctx, `SELECT data::text FROM audit_events WHERE action = 'session.admin_revoke'`).Scan(&data); err != nil ||
		!strings.Contains(data, `"sessions": 2`) || !strings.Contains(data, "test") {
		t.Fatalf("audit data %s %v", data, err)
	}
}

func TestIdleAndAbsoluteExpiryInPostgres(t *testing.T) {
	e := setup(t)
	e.sm.IdleTimeout = 30 * time.Minute
	v, _ := e.sm.Issue(ctx, core.Principal{Subject: "oidc:a"}, "", "")
	for range 8 { // active every 20 min up to 160 min of a 12h lifetime
		e.clock.advance(20 * time.Minute)
		if _, err := e.sm.Resolve(ctx, v); err != nil {
			t.Fatal(err)
		}
	}
	e.clock.advance(31 * time.Minute)
	if _, err := e.sm.Resolve(ctx, v); err == nil {
		t.Fatal("idle session accepted")
	}

	e.sm.TTL, e.sm.IdleTimeout = time.Hour, 30*time.Minute
	w, _ := e.sm.Issue(ctx, core.Principal{Subject: "oidc:a"}, "", "")
	e.clock.advance(25 * time.Minute)
	if _, err := e.sm.Resolve(ctx, w); err != nil {
		t.Fatal(err)
	}
	e.clock.advance(25 * time.Minute)
	if _, err := e.sm.Resolve(ctx, w); err != nil {
		t.Fatal(err)
	}
	e.clock.advance(25 * time.Minute)
	if _, err := e.sm.Resolve(ctx, w); err == nil {
		t.Fatal("session accepted past its absolute lifetime")
	}

	// The jobs role sweeps both.
	jobs := &pgsession.Store{Pool: e.jobs}
	deleted, err := jobs.DeleteExpired(ctx, e.clock.now(), 30*time.Minute)
	if err != nil || deleted != 2 {
		t.Fatalf("swept %d, %v", deleted, err)
	}
}

func TestStolenDatabaseDumpYieldsNoSession(t *testing.T) {
	e := setup(t)
	v, _ := e.sm.Issue(ctx, core.Principal{Subject: "oidc:a"}, "refresh-secret", "")
	id, _, _ := strings.Cut(v, ".")
	var dump string
	if err := e.owner.QueryRow(ctx, `SELECT string_agg(s::text, '|') FROM sessions s`).Scan(&dump); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(dump, id) || strings.Contains(dump, "refresh-secret") {
		t.Fatal("session id or refresh token readable in the sessions table")
	}
	var hash []byte
	if err := e.owner.QueryRow(ctx, `SELECT id_hash FROM sessions`).Scan(&hash); err != nil {
		t.Fatal(err)
	}
	for _, guess := range []string{string(hash), id[:10], ""} {
		if _, err := e.sm.Resolve(ctx, guess); err == nil {
			t.Fatalf("value %q resolved", guess)
		}
	}
}

func TestClaimRecheckHasOneWinner(t *testing.T) {
	e := setup(t)
	v, _ := e.sm.Issue(ctx, core.Principal{Subject: "oidc:a"}, "", "")
	_ = v
	var h []byte
	if err := e.owner.QueryRow(ctx, `SELECT id_hash FROM sessions`).Scan(&h); err != nil {
		t.Fatal(err)
	}
	var old time.Time
	if err := e.owner.QueryRow(ctx, `SELECT groups_checked_at FROM sessions`).Scan(&old); err != nil {
		t.Fatal(err)
	}
	var wins atomic.Int32
	var wg sync.WaitGroup
	for i := range 8 {
		wg.Go(func() {
			won, err := e.store.ClaimRecheck(ctx, h, old, old.Add(time.Duration(i+1)*time.Second))
			if err != nil {
				t.Error(err)
			}
			if won {
				wins.Add(1)
			}
		})
	}
	wg.Wait()
	if wins.Load() != 1 {
		t.Fatalf("%d winners", wins.Load())
	}
}
