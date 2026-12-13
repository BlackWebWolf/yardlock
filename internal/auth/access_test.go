package auth

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"
)

// newAnyHarness is a google provider with allow_any_account signing in a consumer account (no hd).
func newAnyHarness(t *testing.T, mut func(*OIDCConfig)) *googleHarness {
	t.Helper()
	h := newGoogleHarness(t, func(c *OIDCConfig) {
		c.AllowedHostedDomains, c.AllowAnyAccount = nil, true
		if mut != nil {
			mut(c)
		}
	})
	h.setClaims("alice-123", "alice@gmail.com", true)
	return h
}

func (h *googleHarness) setClaims(sub, email string, verified bool) {
	h.idp.mu.Lock()
	defer h.idp.mu.Unlock()
	h.idp.claimMut = func(c map[string]any) {
		delete(c, "groups")
		delete(c, "hd")
		c["sub"], c["email"], c["email_verified"], c["name"] = sub, email, verified, "Alice"
	}
}

func (h *googleHarness) session(t *testing.T, w *httptest.ResponseRecorder) *http.Cookie {
	t.Helper()
	return cookieNamed(w, SessionCookie)
}

func TestProviderAccountModeConfig(t *testing.T) {
	sm, _, _ := newClockedManager(t, time.Hour)
	for name, cfg := range map[string]OIDCConfig{
		"neither":                           {Kind: KindGoogle, ClientID: "c", Sessions: sm, RequireGroup: true},
		"both":                              {Kind: KindGoogle, ClientID: "c", Sessions: sm, RequireGroup: true, AllowAnyAccount: true, AllowedHostedDomains: []string{"example.com"}},
		"any account without require group": {Kind: KindGoogle, ClientID: "c", Sessions: sm, AllowAnyAccount: true},
		"oidc any account without group":    {Kind: KindOIDC, ClientID: "c", Sessions: sm, AllowAnyAccount: true},
	} {
		if _, err := NewOIDCLogin(t.Context(), cfg); err == nil || !strings.Contains(err.Error(), "auth:") {
			t.Errorf("%s: loaded (%v)", name, err)
		}
	}
	h := newAnyHarness(t, nil)
	w := httptest.NewRecorder()
	h.login.Login(w, httptest.NewRequest(http.MethodGet, "/auth/login", nil))
	if loc := w.Header().Get("Location"); strings.Contains(loc, "hd=") || !strings.Contains(loc, "scope=openid+profile+email") {
		t.Fatalf("authorization URL %s", loc)
	}
}

func TestConsumerAccountOnlyInAnyAccountMode(t *testing.T) {
	hd := newGoogleHarness(t, nil)
	hd.setClaims("alice-123", "alice@gmail.com", true)
	hd.assign(t, "alice@gmail.com", "prod-approvers")
	if w := hd.signIn(t); !isLoginError(w, LoginDomain) {
		t.Fatalf("hosted-domain mode admitted a consumer account: %q", w.Header().Get("Location"))
	}

	h := newAnyHarness(t, nil)
	h.assign(t, "alice@gmail.com", "prod-approvers")
	sc := h.session(t, h.signIn(t))
	if sc == nil {
		t.Fatal("consumer account refused in any-account mode")
	}
	p, err := h.sm.Resolve(t.Context(), sc.Value)
	if err != nil || p.Subject != "idp:google:alice-123" || !slices.Equal(p.Groups, []string{"prod-approvers"}) {
		t.Fatalf("principal %+v %v", p, err)
	}
}

func TestAnyAccountRefusals(t *testing.T) {
	h := newAnyHarness(t, func(c *OIDCConfig) { c.AllowedEmails = []string{"Alice@Gmail.com"} })
	h.assign(t, "alice@gmail.com", "prod-approvers")
	h.assign(t, "mallory@gmail.com", "prod-approvers")

	h.setClaims("alice-123", "alice@gmail.com", false)
	if w := h.signIn(t); !isLoginError(w, LoginEmailUnverified) || h.session(t, w) != nil {
		t.Fatalf("unverified email: %q", w.Header().Get("Location"))
	}
	h.setClaims("m-1", "mallory@gmail.com", true)
	if w := h.signIn(t); !isLoginError(w, LoginDomain) || h.session(t, w) != nil {
		t.Fatalf("email outside allowed_emails: %q", w.Header().Get("Location"))
	}
	if reqs, _ := h.dir.AccessRequests(t.Context(), 10); len(reqs) != 0 {
		t.Fatalf("refused account recorded: %+v", reqs)
	}
	h.setClaims("alice-123", "alice@gmail.com", true)
	if h.session(t, h.signIn(t)) == nil {
		t.Fatal("allowed email refused")
	}
}

// Assignments bind to the subject on first sign-in: an email change keeps them, a new account with the
// old email does not inherit them.
func TestAssignmentBindsToSubject(t *testing.T) {
	h := newAnyHarness(t, nil)
	h.assign(t, "alice@gmail.com", "prod-approvers")
	sc := h.session(t, h.signIn(t))
	if sc == nil {
		t.Fatal("first sign-in refused")
	}

	h.setClaims("alice-123", "alice.new@gmail.com", true)
	h.clock.advance(6 * time.Minute)
	if p, err := h.sm.Resolve(t.Context(), sc.Value); err != nil || !slices.Equal(p.Groups, []string{"prod-approvers"}) {
		t.Fatalf("re-check after email change: %+v %v", p, err)
	}
	if h.session(t, h.signIn(t)) == nil {
		t.Fatal("sign-in after email change refused")
	}

	h.setClaims("other-999", "alice@gmail.com", true)
	w := h.signIn(t)
	if !isLoginError(w, LoginNoGroups) || h.session(t, w) != nil {
		t.Fatalf("reused email inherited groups: %q", w.Header().Get("Location"))
	}
	users, _ := h.dir.Users(t.Context(), "", 10)
	if len(users) != 1 || users[0].Subject != "idp:google:alice-123" || users[0].Email != "alice.new@gmail.com" || len(users[0].Assignments) != 1 {
		t.Fatalf("users %+v", users)
	}
}

func TestNoGroupSignInRecordsAccessRequest(t *testing.T) {
	h := newAnyHarness(t, nil)
	rt := &Routes{Logins: Logins{h.login}, Sessions: h.sm}
	mux := http.NewServeMux()
	rt.Mount(mux)

	w := h.signIn(t)
	if !isLoginError(w, LoginNoGroups) || h.session(t, w) != nil || len(h.store.Raw()) != 0 {
		t.Fatalf("no-group sign-in: %q", w.Header().Get("Location"))
	}
	pc := cookieNamed(w, pendingCookie)
	if pc == nil || !pc.HttpOnly || strings.Contains(pc.Value, "alice@") {
		t.Fatalf("pending cookie %+v", pc)
	}
	r := httptest.NewRequest(http.MethodGet, "/auth/pending", nil)
	r.AddCookie(pc)
	pw := httptest.NewRecorder()
	mux.ServeHTTP(pw, r)
	if pw.Code != http.StatusOK || strings.TrimSpace(pw.Body.String()) != `{"email":"alice@gmail.com"}` {
		t.Fatalf("pending: %d %s", pw.Code, pw.Body)
	}
	pc.Value = strings.Replace(pc.Value, pc.Value[:4], "Ym9i", 1)
	r = httptest.NewRequest(http.MethodGet, "/auth/pending", nil)
	r.AddCookie(pc)
	pw = httptest.NewRecorder()
	mux.ServeHTTP(pw, r)
	if pw.Code != http.StatusNotFound {
		t.Fatalf("forged pending cookie: %d", pw.Code)
	}

	h.clock.advance(time.Minute)
	h.signIn(t)
	reqs, _ := h.dir.AccessRequests(t.Context(), 10)
	if len(reqs) != 1 || reqs[0].Subject != "idp:google:alice-123" || reqs[0].Email != "alice@gmail.com" || reqs[0].Display != "Alice" ||
		reqs[0].Attempts != 2 || !reqs[0].LastAt.After(reqs[0].FirstAt) {
		t.Fatalf("requests %+v", reqs)
	}
	if users, _ := h.dir.Users(t.Context(), "", 10); len(users) != 0 {
		t.Fatalf("group-less identity recorded: %+v", users)
	}
}

func TestAccessRequestCap(t *testing.T) {
	d := NewMemoryDirectory(nil)
	at := time.Unix(1_000_000, 0)
	add := func(sub string) {
		at = at.Add(time.Minute)
		if err := d.RequestAccess(t.Context(), AccessRequest{Provider: "google", Subject: sub, LastAt: at}, 3); err != nil {
			t.Fatal(err)
		}
	}
	add("a")
	add("b")
	add("c")
	if err := d.DismissAccess(t.Context(), "google", "b", "eve", "spam", at); err != nil {
		t.Fatal(err)
	}
	add("d") // evicts dismissed b first
	add("e") // then the oldest, a
	add("e")
	reqs, _ := d.AccessRequests(t.Context(), 10)
	var subs []string
	for _, r := range reqs {
		subs = append(subs, r.Subject)
	}
	if !slices.Equal(subs, []string{"e", "d", "c"}) || reqs[0].Attempts != 2 {
		t.Fatalf("requests %v %+v", subs, reqs)
	}
}

func TestAccessRequestGlobalRateLimit(t *testing.T) {
	h := newAnyHarness(t, func(c *OIDCConfig) { c.RequestLimit = NewRateLimiter(1, time.Hour) })
	h.signIn(t)
	h.setClaims("bob-1", "bob@gmail.com", true)
	w := h.signIn(t)
	if !isLoginError(w, LoginNoGroups) || cookieNamed(w, pendingCookie) == nil {
		t.Fatalf("rate-limited sign-in answered differently: %q", w.Header().Get("Location"))
	}
	if reqs, _ := h.dir.AccessRequests(t.Context(), 10); len(reqs) != 1 || reqs[0].Subject != "idp:google:alice-123" {
		t.Fatalf("requests %+v", reqs)
	}
}

func TestCallbackPerIPLimit(t *testing.T) {
	h := newAnyHarness(t, nil)
	rt := &Routes{Logins: Logins{h.login}, Sessions: h.sm, CallbackLimit: NewRateLimiter(2, time.Hour),
		TrustedProxies: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}}
	mux := http.NewServeMux()
	rt.Mount(mux)
	call := func(remote, xff string) string {
		r := httptest.NewRequest(http.MethodGet, "/auth/callback?code=x&state=y", nil)
		r.RemoteAddr = remote
		if xff != "" {
			r.Header.Set("X-Forwarded-For", xff)
		}
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		return w.Header().Get("Location")
	}
	for range 2 {
		if loc := call("10.1.1.1:1", "198.51.100.7, 10.2.2.2"); loc != "/?login_error="+LoginFailed {
			t.Fatalf("allowed callback: %q", loc)
		}
	}
	if loc := call("10.1.1.1:1", "203.0.113.9, 198.51.100.7"); loc != "/?login_error="+LoginRateLimited {
		t.Fatalf("third callback from one client: %q", loc)
	}
	if loc := call("10.1.1.1:1", "203.0.113.9"); loc != "/?login_error="+LoginFailed {
		t.Fatalf("other client limited: %q", loc)
	}
	if loc := call("192.0.2.1:1", "198.51.100.8"); loc != "/?login_error="+LoginFailed {
		t.Fatalf("untrusted peer: %q", loc)
	}
	if loc := call("192.0.2.1:1", "198.51.100.9"); loc != "/?login_error="+LoginFailed {
		t.Fatalf("untrusted peer, spoofed XFF: %q", loc)
	}
	if loc := call("192.0.2.1:1", ""); loc != "/?login_error="+LoginRateLimited {
		t.Fatalf("untrusted peer XFF honoured: %q", loc)
	}
}

func TestRateLimiterRefills(t *testing.T) {
	now := time.Unix(0, 0)
	l := NewRateLimiter(2, time.Minute)
	l.Now = func() time.Time { return now }
	for i, want := range []bool{true, true, false} {
		if l.Allow("a") != want {
			t.Fatalf("burst call %d", i)
		}
	}
	if !l.Allow("b") {
		t.Fatal("keys share a bucket")
	}
	now = now.Add(30 * time.Second)
	if !l.Allow("a") || l.Allow("a") {
		t.Fatal("refill")
	}
}

// A generic oidc provider gets the same rules: allowed_emails, access requests, sub-bound grants.
func TestOIDCProviderAccessRequests(t *testing.T) {
	h := newGoogleHarness(t, func(c *OIDCConfig) {
		c.ID, c.Kind, c.AllowedHostedDomains, c.AllowAnyAccount, c.GroupsClaim = "gitlab", KindOIDC, nil, true, "groups"
		c.AllowedEmails = []string{"alice@gmail.com"}
	})
	h.setClaims("alice-123", "alice@gmail.com", true)
	if w := h.signIn(t); !isLoginError(w, LoginNoGroups) {
		t.Fatalf("no-group oidc sign-in: %q", w.Header().Get("Location"))
	}
	if _, err := h.dir.ChangeGroups(t.Context(), GroupChange{Provider: "gitlab", Subject: "idp:gitlab:alice-123", Add: []string{"dev"}, AccessRequest: true, By: "oidc:eve", Reason: "r", At: h.clock.now()}); err != nil {
		t.Fatal(err)
	}
	if h.session(t, h.signIn(t)) == nil {
		t.Fatal("granted oidc user refused")
	}
	h.setClaims("x", "x@gmail.com", true)
	if w := h.signIn(t); !isLoginError(w, LoginDomain) {
		t.Fatalf("oidc allowed_emails: %q", w.Header().Get("Location"))
	}
}

func TestAccessRequestsAPI(t *testing.T) {
	h := newUsersHarness(t)
	g := h.g
	g.login.cfg.AllowedHostedDomains, g.login.cfg.AllowAnyAccount = nil, true
	g.setClaims("carol-1", "carol@gmail.com", true)
	eve := h.session(t, "eve", "eve@example.com", "admins")
	alice := h.session(t, "alice", "alice@example.com", "prod-approvers")

	if w := g.signIn(t); !isLoginError(w, LoginNoGroups) {
		t.Fatalf("sign-in: %q", w.Header().Get("Location"))
	}
	g.setClaims("dave-1", "dave@gmail.com", true)
	g.signIn(t)

	if w := h.do(t, alice, http.MethodGet, "/api/v1/admin/users/access-requests", nil); w.Code != http.StatusForbidden {
		t.Fatalf("non-admin list: %d", w.Code)
	}
	w := h.do(t, eve, http.MethodGet, "/api/v1/admin/users/access-requests", nil)
	var list struct{ Requests []accessRequestView }
	_ = json.Unmarshal(w.Body.Bytes(), &list)
	if w.Code != http.StatusOK || len(list.Requests) != 2 || list.Requests[0].Email == "" || list.Requests[0].Attempts != 1 {
		t.Fatalf("list: %d %s", w.Code, w.Body)
	}

	req := func(subject, reason string, groups ...string) map[string]any {
		b := map[string]any{"provider": "google", "subject": subject, "groups": append([]string{}, groups...)}
		if reason != "" {
			b["reason"] = reason
		}
		return b
	}
	grant := req("idp:google:carol-1", "new maintainer", "developers", "prod-approvers")
	wrongProvider := req("idp:google:carol-1", "r", "prod-approvers")
	wrongProvider["provider"] = "gitlab"
	for name, tc := range map[string]struct {
		body    map[string]any
		status  int
		invalid bool
	}{
		"no group":       {req("idp:google:carol-1", "r"), http.StatusBadRequest, true},
		"no reason":      {req("idp:google:carol-1", "", "prod-approvers"), http.StatusBadRequest, true},
		"unknown":        {req("idp:google:nobody", "r", "prod-approvers"), http.StatusNotFound, false},
		"self":           {req("idp:google:eve", "r", "prod-approvers"), http.StatusConflict, false},
		"unknown group":  {req("idp:google:carol-1", "r", "prod-approvers", "root"), http.StatusBadRequest, false},
		"wrong provider": {wrongProvider, http.StatusBadRequest, false},
	} {
		if w := h.do(t, eve, http.MethodPost, "/api/v1/admin/users/access-requests/grant", tc.body, tc.invalid); w.Code != tc.status {
			t.Errorf("%s: %d %s", name, w.Code, w.Body)
		}
	}
	w = h.do(t, eve, http.MethodPost, "/api/v1/admin/users/access-requests/grant", grant)
	var res struct {
		User  userView
		Added []string
	}
	_ = json.Unmarshal(w.Body.Bytes(), &res)
	if w.Code != http.StatusOK || res.User.Subject != "idp:google:carol-1" || res.User.Email != "carol@gmail.com" || !res.User.Pending ||
		len(res.User.Groups) != 2 || res.User.Groups[0].Reason != "new maintainer" || !slices.Equal(res.Added, []string{"developers", "prod-approvers"}) {
		t.Fatalf("grant: %d %s", w.Code, w.Body)
	}
	if w := h.do(t, eve, http.MethodPost, "/api/v1/admin/users/access-requests/grant", grant); w.Code != http.StatusNotFound {
		t.Fatalf("second grant: %d", w.Code)
	}

	g.setClaims("carol-1", "carol@gmail.com", true)
	sc := g.session(t, g.signIn(t))
	if sc == nil {
		t.Fatal("granted user got no session")
	}
	if p, err := g.sm.Resolve(t.Context(), sc.Value); err != nil || !slices.Equal(p.Groups, []string{"developers", "prod-approvers"}) {
		t.Fatalf("granted principal %+v %v", p, err)
	}

	dismiss := map[string]string{"provider": "google", "subject": "idp:google:dave-1", "reason": "unknown person"}
	if w := h.do(t, eve, http.MethodPost, "/api/v1/admin/users/access-requests/dismiss", dismiss); w.Code != http.StatusNoContent {
		t.Fatalf("dismiss: %d %s", w.Code, w.Body)
	}
	if w := h.do(t, eve, http.MethodPost, "/api/v1/admin/users/access-requests/dismiss", dismiss); w.Code != http.StatusNotFound {
		t.Fatalf("second dismiss: %d", w.Code)
	}
	g.setClaims("dave-1", "dave@gmail.com", true)
	g.signIn(t)
	w = h.do(t, eve, http.MethodGet, "/api/v1/admin/users/access-requests", nil)
	if w.Code != http.StatusOK || strings.TrimSpace(w.Body.String()) != `{"requests":[]}` {
		t.Fatalf("after grant and dismiss: %s", w.Body)
	}

	w = h.do(t, eve, http.MethodGet, "/api/v1/admin/users/events?provider=google&email=carol@gmail.com&subject=idp:google:carol-1", nil)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"access_request":true`) {
		t.Fatalf("carol events: %s", w.Body)
	}
	w = h.do(t, eve, http.MethodGet, "/api/v1/admin/users/events?provider=google&subject=idp:google:dave-1", nil)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"action":"user.access_dismiss"`) || !strings.Contains(w.Body.String(), "unknown person") {
		t.Fatalf("dave events: %s", w.Body)
	}
}

func TestAssignBySubjectAndAmbiguousEmail(t *testing.T) {
	h := newUsersHarness(t)
	eve := h.session(t, "eve", "eve@example.com", "admins")
	h.session(t, "old", "pat@example.com")
	h.session(t, "new", "pat@example.com")
	if w := h.do(t, eve, http.MethodPost, "/api/v1/admin/users/groups/set", set("pat@example.com", "r", "revokers")); w.Code != http.StatusConflict || errCode(t, w) != "ambiguous_email" {
		t.Fatalf("ambiguous: %d %s", w.Code, w.Body)
	}
	body := map[string]any{"provider": "google", "email": "pat@example.com", "subject": "idp:google:new", "groups": []string{"revokers"}, "reason": "r"}
	w := h.do(t, eve, http.MethodPost, "/api/v1/admin/users/groups/set", body)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"subject":"idp:google:new"`) {
		t.Fatalf("by subject: %d %s", w.Code, w.Body)
	}
	if g, _ := h.g.dir.Assigned(t.Context(), "google", "idp:google:old", "pat@example.com", true); len(g) != 0 {
		t.Fatalf("old identity got %v", g)
	}
	body["subject"] = "idp:google:ghost"
	if w := h.do(t, eve, http.MethodPost, "/api/v1/admin/users/groups/set", body); w.Code != http.StatusNotFound {
		t.Fatalf("unknown subject: %d", w.Code)
	}
	body["subject"] = "idp:google:eve"
	body["email"] = ""
	if w := h.do(t, eve, http.MethodPost, "/api/v1/admin/users/groups/set", body); w.Code != http.StatusConflict {
		t.Fatalf("self by subject: %d", w.Code)
	}
}
