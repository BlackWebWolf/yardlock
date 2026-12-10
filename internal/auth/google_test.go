package auth

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

type googleHarness struct {
	*oidcHarness
	dir   *MemoryDirectory
	store *MemorySessionStore
	clock *clock
}

// newGoogleHarness serves a fake Google: discovery + JWKS, hd and email_verified claims, no groups claim,
// and refresh grants that keep the refresh token (Google does not rotate it).
func newGoogleHarness(t *testing.T, mut func(*OIDCConfig)) *googleHarness {
	t.Helper()
	idp := newFakeIdP(t)
	idp.noRotate = true
	idp.claimMut = func(c map[string]any) {
		delete(c, "groups")
		c["hd"], c["email_verified"] = "example.com", true
	}
	sm, store, c := newClockedManager(t, 12*time.Hour)
	dir := NewMemoryDirectory(store)
	cfg := OIDCConfig{
		ID: "google", Name: "Google", Kind: KindGoogle, Issuer: idp.srv.URL, ClientID: oidcClientID, ClientSecret: oidcSecret,
		RedirectURL: "https://yardlock.example/auth/callback", AllowedHostedDomains: []string{"example.com"},
		RequireGroup: true, Directory: dir, Sessions: sm,
	}
	if mut != nil {
		mut(&cfg)
	}
	l, err := NewOIDCLogin(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	return &googleHarness{oidcHarness: &oidcHarness{idp: idp, login: l, sm: sm}, dir: dir, store: store, clock: c}
}

func (h *googleHarness) signIn(t *testing.T) *httptest.ResponseRecorder {
	t.Helper()
	flow, state := h.start(t)
	return h.callback("code=c1&state="+state, flow)
}

func (h *googleHarness) assign(t *testing.T, email, group string) {
	t.Helper()
	if _, err := h.dir.ChangeGroups(t.Context(), GroupChange{Provider: "google", Email: email, Add: []string{group}, By: "oidc:eve", Reason: "r", At: h.clock.now()}); err != nil {
		t.Fatal(err)
	}
}

func TestGoogleAuthorizationRequest(t *testing.T) {
	h := newGoogleHarness(t, nil)
	w := httptest.NewRecorder()
	h.login.Login(w, httptest.NewRequest(http.MethodGet, "/auth/login", nil))
	loc, _ := url.Parse(w.Header().Get("Location"))
	q := loc.Query()
	if q.Get("access_type") != "offline" || q.Get("prompt") != "consent" || q.Get("hd") != "example.com" ||
		strings.Contains(q.Get("scope"), "offline_access") || q.Get("scope") != "openid profile email" {
		t.Fatalf("authorization URL %s", loc)
	}
}

func TestGoogleProviderNeedsHostedDomain(t *testing.T) {
	sm, _, _ := newClockedManager(t, time.Hour)
	for name, cfg := range map[string]OIDCConfig{
		"no domain":      {Kind: KindGoogle, ClientID: "c", Sessions: sm, Issuer: "https://unused.example"},
		"offline_access": {Kind: KindGoogle, ClientID: "c", Sessions: sm, AllowedHostedDomains: []string{"example.com"}, Scopes: []string{"openid", "offline_access"}},
		"groups claim":   {Kind: KindGoogle, ClientID: "c", Sessions: sm, AllowedHostedDomains: []string{"example.com"}, GroupsClaim: "groups"},
	} {
		if _, err := NewOIDCLogin(t.Context(), cfg); err == nil {
			t.Errorf("%s: google provider loaded", name)
		}
	}
}

func TestGoogleSignInRefusals(t *testing.T) {
	cases := map[string]struct {
		mut  func(map[string]any)
		code string
	}{
		"wrong domain":     {func(c map[string]any) { c["hd"] = "evil.example" }, LoginDomain},
		"missing hd":       {func(c map[string]any) { delete(c, "hd") }, LoginDomain},
		"consumer gmail":   {func(c map[string]any) { delete(c, "hd"); c["email"] = "alice@gmail.com" }, LoginDomain},
		"unverified email": {func(c map[string]any) { c["email_verified"] = false }, LoginEmailUnverified},
		"no verified flag": {func(c map[string]any) { delete(c, "email_verified") }, LoginEmailUnverified},
		"not in any group": {func(map[string]any) {}, LoginNoGroups},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			h := newGoogleHarness(t, nil)
			if name != "not in any group" {
				h.assign(t, "alice@example.com", "prod-approvers")
				h.assign(t, "alice@gmail.com", "prod-approvers")
			}
			base := h.idp.claimMut
			h.idp.claimMut = func(c map[string]any) { base(c); tc.mut(c) }
			w := h.signIn(t)
			if !isLoginError(w, tc.code) || cookieNamed(w, SessionCookie) != nil || len(h.store.Raw()) != 0 {
				t.Fatalf("got %d %q", w.Code, w.Header().Get("Location"))
			}
		})
	}
}

func TestGoogleSignInWithAssignedGroup(t *testing.T) {
	h := newGoogleHarness(t, nil)
	h.assign(t, "alice@example.com", "prod-approvers")
	w := h.signIn(t)
	sc := cookieNamed(w, SessionCookie)
	if w.Code != http.StatusFound || sc == nil {
		t.Fatalf("sign-in %d %q", w.Code, w.Header().Get("Location"))
	}
	p, err := h.sm.Resolve(t.Context(), sc.Value)
	if err != nil {
		t.Fatal(err)
	}
	if p.Subject != "idp:google:alice-123" || p.Display != "alice@example.com" || !slices.Equal(p.Groups, []string{"prod-approvers"}) {
		t.Fatalf("principal %+v", p)
	}
	if rec := h.store.Raw()[0]; rec.Provider != "google" {
		t.Fatalf("session provider %q", rec.Provider)
	}
}

func writeFile(t *testing.T, path, s string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(s), 0o600); err != nil {
		t.Fatal(err)
	}
}

// The re-check refreshes at the same (fake) Google issuer, keeps Google's non-rotating refresh token and
// re-resolves groups: a user removed from the mapping loses access at the next re-check.
func TestGoogleRecheckAndRemovalFromMapping(t *testing.T) {
	path := filepath.Join(t.TempDir(), "groups.yaml")
	writeFile(t, path, "users:\n  alice@example.com: [prod-approvers]\n")
	static, err := LoadStaticGroups(path)
	if err != nil {
		t.Fatal(err)
	}
	h := newGoogleHarness(t, func(c *OIDCConfig) { c.Static = static })
	sc := cookieNamed(h.signIn(t), SessionCookie)
	if sc == nil {
		t.Fatal("no session")
	}
	for range 2 {
		h.clock.advance(6 * time.Minute)
		p, err := h.sm.Resolve(t.Context(), sc.Value)
		if err != nil || !slices.Equal(p.Groups, []string{"prod-approvers"}) {
			t.Fatalf("recheck: %v %+v", err, p)
		}
	}
	h.idp.mu.Lock()
	calls, live := h.idp.refreshCalls, len(h.idp.refresh)
	h.idp.mu.Unlock()
	if calls != 2 || live != 1 {
		t.Fatalf("refresh calls %d, live refresh tokens %d", calls, live)
	}

	writeFile(t, path, "users: {}\n")
	h.clock.advance(6 * time.Minute)
	if _, err := h.sm.Resolve(t.Context(), sc.Value); err == nil {
		t.Fatal("session survived removal from the mapping")
	}
	if ev := h.store.Events[len(h.store.Events)-1]; ev.Action != AuditSessionIdPEnd || !strings.Contains(ev.Reason, LoginNoGroups) {
		t.Fatalf("last event %+v", ev)
	}
}

func TestAssignmentRemovalTakesEffectAtOnce(t *testing.T) {
	h := newGoogleHarness(t, nil)
	h.assign(t, "alice@example.com", "prod-approvers")
	h.assign(t, "alice@example.com", "dev")
	sc := cookieNamed(h.signIn(t), SessionCookie)
	if p, _ := h.sm.Resolve(t.Context(), sc.Value); !slices.Equal(p.Groups, []string{"dev", "prod-approvers"}) {
		t.Fatalf("groups %v", p.Groups)
	}
	if _, err := h.dir.ChangeGroups(t.Context(), GroupChange{Provider: "google", Subject: "idp:google:alice-123", Remove: []string{"prod-approvers"}, By: "oidc:eve", Reason: "left team", At: h.clock.now()}); err != nil {
		t.Fatal(err)
	}
	p, err := h.sm.Resolve(t.Context(), sc.Value)
	if err != nil || !slices.Equal(p.Groups, []string{"dev"}) {
		t.Fatalf("after removal (no clock advance): %v %v", err, p.Groups)
	}
	h.idp.mu.Lock()
	calls := h.idp.refreshCalls
	h.idp.mu.Unlock()
	if calls != 1 {
		t.Fatalf("removal did not force a re-check: %d refresh calls", calls)
	}
}

func TestStaticGroups(t *testing.T) {
	path := filepath.Join(t.TempDir(), "groups.yaml")
	writeFile(t, path, "users:\n  Alice@Example.com: [prod-approvers]\ndomains:\n  example.com: [developers, prod-approvers]\n")
	s, err := LoadStaticGroups(path)
	if err != nil {
		t.Fatal(err)
	}
	for email, want := range map[string][]string{
		"alice@example.com": {"prod-approvers", "developers"},
		"bob@EXAMPLE.com":   {"developers", "prod-approvers"},
		"carol@other.org":   nil,
		"not-an-email":      nil,
	} {
		if got, err := s.Groups(t.Context(), email); err != nil || !slices.Equal(got, want) {
			t.Errorf("%s: %v %v, want %v", email, got, err, want)
		}
	}
	writeFile(t, path, "users: {}\ndomains: {}\nextra: 1\n")
	if _, err := s.Groups(t.Context(), "alice@example.com"); err == nil {
		t.Fatal("unknown key accepted")
	}
	if _, err := LoadStaticGroups(filepath.Join(t.TempDir(), "missing.yaml")); err == nil {
		t.Fatal("missing file accepted")
	}
}
