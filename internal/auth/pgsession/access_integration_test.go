//go:build integration

package pgsession_test

import (
	"io/fs"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/BlackWebWolf/yardlock/internal/audit"
	"github.com/BlackWebWolf/yardlock/internal/auth"
	"github.com/BlackWebWolf/yardlock/internal/auth/pgsession"
	"github.com/BlackWebWolf/yardlock/internal/catalog"
	"github.com/BlackWebWolf/yardlock/internal/testutil"
	"github.com/BlackWebWolf/yardlock/migrations"
)

func googleSignIn(t *testing.T, l *auth.OIDCLogin, g *fakeGoogle) *httptest.ResponseRecorder {
	t.Helper()
	w := httptest.NewRecorder()
	l.Login(w, httptest.NewRequest(http.MethodGet, "https://yardlock.example/auth/login", nil))
	loc, _ := url.Parse(w.Header().Get("Location"))
	q := loc.Query()
	g.mu.Lock()
	g.nonces["c1"] = q.Get("nonce")
	g.mu.Unlock()
	r := httptest.NewRequest(http.MethodGet, "https://yardlock.example/auth/callback?code=c1&state="+q.Get("state"), nil)
	r.AddCookie(w.Result().Cookies()[0])
	cw := httptest.NewRecorder()
	l.Callback(cw, r)
	return cw
}

func sessionCookie(w *httptest.ResponseRecorder) string {
	for _, c := range w.Result().Cookies() {
		if c.Name == auth.SessionCookie {
			return c.Value
		}
	}
	return ""
}

func (g *fakeGoogle) as(sub, email string) {
	g.mu.Lock()
	g.sub, g.email = sub, email
	g.mu.Unlock()
}

// TestAnyAccountAccessRequests: consumer accounts, access request instead of a session, grant binds to the
// subject, email change keeps and email reuse does not inherit groups, dismiss, against the gateway role.
func TestAnyAccountAccessRequests(t *testing.T) {
	e := setup(t)
	g := newFakeGoogle(t)
	g.hd = ""
	g.as("a-1", "alice@gmail.com")
	dir := &pgsession.Directory{Pool: e.gw, Audit: audit.AppendTx}
	l, err := auth.NewOIDCLogin(ctx, auth.OIDCConfig{
		ID: "google", Name: "Google", Kind: auth.KindGoogle, Issuer: g.srv.URL, ClientID: "google-client", ClientSecret: "s",
		RedirectURL: "https://yardlock.example/auth/callback", AllowAnyAccount: true, RequireGroup: true, Directory: dir, Sessions: e.sm,
	})
	if err != nil {
		t.Fatal(err)
	}

	for range 2 {
		if w := googleSignIn(t, l, g); w.Header().Get("Location") != "/?login_error=no_groups" || sessionCookie(w) != "" {
			t.Fatalf("no-group sign-in: %q", w.Header().Get("Location"))
		}
		e.clock.advance(time.Minute)
	}
	reqs, err := dir.AccessRequests(ctx, 10)
	if err != nil || len(reqs) != 1 || reqs[0].Subject != "idp:google:a-1" || reqs[0].Email != "alice@gmail.com" || reqs[0].Attempts != 2 || reqs[0].Display != "Bob" {
		t.Fatalf("requests %+v %v", reqs, err)
	}
	if users, _ := dir.Users(ctx, "", 10); len(users) != 0 {
		t.Fatalf("group-less identity recorded: %+v", users)
	}

	if _, err := dir.ChangeGroups(ctx, auth.GroupChange{Provider: "google", Subject: "idp:google:a-1", Add: []string{"dev"}, AccessRequest: true, By: "oidc:eve", Reason: "maintainer", At: e.clock.now()}); err != nil {
		t.Fatal(err)
	}
	if _, err := dir.ChangeGroups(ctx, auth.GroupChange{Provider: "google", Subject: "idp:google:a-1", Add: []string{"dev"}, AccessRequest: true, By: "oidc:eve", Reason: "x", At: e.clock.now()}); err != auth.ErrAccessRequestNotFound {
		t.Fatalf("second grant: %v", err)
	}
	if users, _ := dir.Users(ctx, "alice", 10); len(users) != 1 || users[0].LastSeen != nil || users[0].Subject != "idp:google:a-1" || len(users[0].Assignments) != 1 {
		t.Fatalf("granted, not signed in: %+v", users)
	}
	cookie := sessionCookie(googleSignIn(t, l, g))
	if p, err := e.sm.Resolve(ctx, cookie); err != nil || !slices.Equal(p.Groups, []string{"dev"}) {
		t.Fatalf("granted sign-in: %+v %v", p, err)
	}

	g.as("a-1", "alice.renamed@gmail.com")
	e.clock.advance(6 * time.Minute)
	if p, err := e.sm.Resolve(ctx, cookie); err != nil || !slices.Equal(p.Groups, []string{"dev"}) {
		t.Fatalf("re-check after email change: %+v %v", p, err)
	}
	g.as("b-2", "alice@gmail.com")
	if w := googleSignIn(t, l, g); sessionCookie(w) != "" {
		t.Fatal("new account with a reused email inherited groups")
	}

	if _, err := dir.ChangeGroups(ctx, auth.GroupChange{Provider: "google", Email: "carol@gmail.com", Add: []string{"dev"}, By: "oidc:eve", Reason: "joiner", At: e.clock.now()}); err != nil {
		t.Fatal(err)
	}
	g.as("c-3", "carol@gmail.com")
	if sessionCookie(googleSignIn(t, l, g)) == "" {
		t.Fatal("pre-assigned email refused")
	}
	var bound string
	if err := e.owner.QueryRow(ctx, `SELECT subject FROM group_assignments WHERE email = 'carol@gmail.com'`).Scan(&bound); err != nil || bound != "idp:google:c-3" {
		t.Fatalf("pre-assignment not bound: %q %v", bound, err)
	}
	if subs, _ := dir.Subjects(ctx, "google", "carol@gmail.com"); !slices.Equal(subs, []string{"idp:google:c-3"}) {
		t.Fatalf("subjects %v", subs)
	}

	if err := dir.DismissAccess(ctx, "google", "idp:google:b-2", "oidc:eve", "unknown", e.clock.now()); err != nil {
		t.Fatal(err)
	}
	g.as("b-2", "alice@gmail.com")
	googleSignIn(t, l, g)
	if reqs, _ := dir.AccessRequests(ctx, 10); len(reqs) != 0 {
		t.Fatalf("dismissed request resurfaced: %+v", reqs)
	}
	evs, err := dir.Events(ctx, "google", "alice@gmail.com", "idp:google:b-2", 10)
	if err != nil || len(evs) != 1 || evs[0].Action != auth.AuditAccessDismiss {
		t.Fatalf("dismiss events %+v %v", evs, err)
	}
	evs, _ = dir.Events(ctx, "google", "", "idp:google:a-1", 10)
	if len(evs) != 1 || evs[0].Data["access_request"] != true {
		t.Fatalf("grant events %+v", evs)
	}
	if err := audit.New(e.gw).Verify(ctx, 1, 0); err != nil {
		t.Fatalf("audit chain: %v", err)
	}
	if _, err := e.jobs.Exec(ctx, `SELECT 1 FROM access_requests`); err == nil || !strings.Contains(err.Error(), "permission denied") {
		t.Fatalf("jobs role reads access_requests: %v", err)
	}
}

func TestAccessRequestCapPostgres(t *testing.T) {
	e := setup(t)
	dir := &pgsession.Directory{Pool: e.gw, Audit: audit.AppendTx}
	at := time.Unix(1_000_000, 0).UTC()
	add := func(sub string) {
		t.Helper()
		at = at.Add(time.Minute)
		if err := dir.RequestAccess(ctx, auth.AccessRequest{Provider: "google", Subject: sub, LastAt: at}, 3); err != nil {
			t.Fatal(err)
		}
	}
	add("a")
	add("b")
	add("c")
	if err := dir.DismissAccess(ctx, "google", "b", "oidc:eve", "", at); err != nil {
		t.Fatal(err)
	}
	add("d")
	add("e")
	add("e")
	reqs, err := dir.AccessRequests(ctx, 10)
	var subs []string
	for _, r := range reqs {
		subs = append(subs, r.Subject)
	}
	if err != nil || !slices.Equal(subs, []string{"e", "d", "c"}) || reqs[0].Attempts != 2 {
		t.Fatalf("requests %v %+v %v", subs, reqs, err)
	}
	var n int
	if err := e.owner.QueryRow(ctx, `SELECT count(*) FROM access_requests`).Scan(&n); err != nil || n != 3 {
		t.Fatalf("rows %d %v", n, err)
	}
}

// TestMigrationBindsExistingAssignments applies 0013 over 0012 data: email assignments of verified identities
// become bound to each of them, the rest stay pre-assignments.
func TestMigrationBindsExistingAssignments(t *testing.T) {
	dsn := testutil.StartPostgres(t)
	owner, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(owner.Close)
	names, _ := fs.Glob(migrations.FS, "*.sql")
	var later []string
	for _, n := range names {
		if n >= "0013" {
			later = append(later, n)
		}
	}
	if _, err := owner.Exec(ctx, `CREATE TABLE schema_migrations (name text PRIMARY KEY, applied_at timestamptz NOT NULL DEFAULT now())`); err != nil {
		t.Fatal(err)
	}
	if _, err := owner.Exec(ctx, `INSERT INTO schema_migrations (name) SELECT unnest($1::text[])`, later); err != nil {
		t.Fatal(err)
	}
	if err := catalog.Migrate(ctx, owner); err != nil {
		t.Fatal(err)
	}
	if _, err := owner.Exec(ctx, `
		INSERT INTO user_identities (provider, subject, email, email_verified, first_seen_at, last_seen_at) VALUES
			('google', 'idp:google:1', 'bob@example.com', true, now(), now()),
			('google', 'idp:google:2', 'bob@example.com', true, now(), now()),
			('google', 'idp:google:3', 'una@example.com', false, now(), now());
		INSERT INTO group_assignments (provider, email, group_name, assigned_by, assigned_at, reason) VALUES
			('google', 'bob@example.com', 'dev', 'oidc:eve', now(), 'r'),
			('google', 'una@example.com', 'dev', 'oidc:eve', now(), 'r'),
			('google', 'new@example.com', 'dev', 'oidc:eve', now(), 'r')`, pgx.QueryExecModeSimpleProtocol); err != nil {
		t.Fatal(err)
	}
	if _, err := owner.Exec(ctx, `DELETE FROM schema_migrations WHERE name = ANY($1)`, later); err != nil {
		t.Fatal(err)
	}
	if err := catalog.Migrate(ctx, owner); err != nil {
		t.Fatal(err)
	}
	var got string
	if err := owner.QueryRow(ctx, `SELECT string_agg(email || '=' || subject, ',' ORDER BY email, subject) FROM group_assignments`).Scan(&got); err != nil {
		t.Fatal(err)
	}
	if got != "bob@example.com=idp:google:1,bob@example.com=idp:google:2,new@example.com=,una@example.com=" {
		t.Fatalf("assignments after migration: %s", got)
	}
}
