package auth

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/BlackWebWolf/yardlock/internal/core"
)

var personalTokenRe = regexp.MustCompile(`^ylk_[0-9A-Za-z]{43}$`)

func TestGeneratePersonalToken(t *testing.T) {
	seen := map[string]bool{}
	for range 200 {
		tok, err := GeneratePersonalToken()
		if err != nil {
			t.Fatal(err)
		}
		if !personalTokenRe.MatchString(tok) || seen[tok] {
			t.Fatalf("bad or repeated token %q", tok)
		}
		seen[tok] = true
	}
}

type tokenHarness struct {
	*usersHarness
	store *MemPersonalTokenStore
	pt    *PersonalTokens
}

func newTokenHarness(t *testing.T) *tokenHarness {
	t.Helper()
	h := newUsersHarness(t)
	store := &MemPersonalTokenStore{Directory: h.g.dir}
	pt := &PersonalTokens{
		Store: store, MaxTTL: 180 * day, MaxActive: 3, Now: h.g.clock.now,
		Providers: func(id string) (TokenGroupResolver, bool) {
			r, ok := h.g.sm.Refreshers[id].(TokenGroupResolver)
			return r, ok
		},
	}
	h.rt.Tokens, h.rt.Auth.Personal = pt, pt
	h.mux = http.NewServeMux()
	h.rt.Mount(h.mux)
	return &tokenHarness{usersHarness: h, store: store, pt: pt}
}

// signIn issues a session and records the identity with its IdP groups, as a sign-in does.
func (h *tokenHarness) signIn(t *testing.T, sub, email string, idp ...string) string {
	t.Helper()
	v := h.session(t, sub, email, idp...)
	err := h.g.dir.Seen(t.Context(), UserSeen{Provider: "google", Subject: "idp:google:" + sub, Email: email, EmailVerified: true, IdPGroups: idp, At: h.g.clock.now()})
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func (h *tokenHarness) bearer(t *testing.T, tok, method, path string, body any) *httptest.ResponseRecorder {
	t.Helper()
	var raw string
	if body != nil {
		b, _ := json.Marshal(body)
		raw = string(b)
	}
	mk := func() *http.Request {
		r := httptest.NewRequest(method, publicOrigin+path, strings.NewReader(raw))
		r.Header.Set("Authorization", "Bearer "+tok)
		if body != nil {
			r.Header.Set("Content-Type", "application/json")
		}
		return r
	}
	return h.spec.serve(t, h.mux, mk, false)
}

// status runs a bearer request without spec validation: the auth middleware answers 401 in plain text here.
func (h *tokenHarness) status(tok string) int {
	r := httptest.NewRequest(http.MethodGet, publicOrigin+"/api/v1/me", nil)
	r.Header.Set("Authorization", "Bearer "+tok)
	w := httptest.NewRecorder()
	h.mux.ServeHTTP(w, r)
	return w.Code
}

type createdToken struct {
	Token  tokenView
	Secret string
}

func (h *tokenHarness) create(t *testing.T, cookie string, body map[string]any) createdToken {
	t.Helper()
	w := h.do(t, cookie, http.MethodPost, "/api/v1/me/tokens", body)
	if w.Code != http.StatusCreated {
		t.Fatalf("create: %d %s", w.Code, w.Body)
	}
	var c createdToken
	if err := json.Unmarshal(w.Body.Bytes(), &c); err != nil {
		t.Fatal(err)
	}
	return c
}

func tokenMe(t *testing.T, w *httptest.ResponseRecorder) (groups []string, admin bool) {
	t.Helper()
	if w.Code != http.StatusOK {
		t.Fatalf("me: %d %s", w.Code, w.Body)
	}
	var me struct {
		Groups []string
		Admin  bool
		Kind   string
	}
	_ = json.Unmarshal(w.Body.Bytes(), &me)
	if me.Kind != "user" {
		t.Fatalf("token principal kind %q", me.Kind)
	}
	slices.Sort(me.Groups)
	return me.Groups, me.Admin
}

func TestPersonalTokenCarriesCurrentGroups(t *testing.T) {
	h := newTokenHarness(t)
	bob := h.signIn(t, "bob", "bob@example.com", "developers")
	h.g.assign(t, "bob@example.com", "prod-approvers")

	c := h.create(t, bob, map[string]any{"name": "laptop npm"})
	if !personalTokenRe.MatchString(c.Secret) || c.Token.Prefix != c.Secret[:10] || c.Token.Name != "laptop npm" ||
		c.Token.Subject != "idp:google:bob" || !c.Token.ExpiresAt.Equal(c.Token.CreatedAt.Add(90*day)) {
		t.Fatalf("created %+v", c)
	}
	for _, r := range h.store.rows {
		if strings.Contains(r.Prefix+r.Name+r.Display, c.Secret[10:]) || r.Hash != HashToken(c.Secret) {
			t.Fatal("secret stored")
		}
	}

	groups, _ := tokenMe(t, h.bearer(t, c.Secret, http.MethodGet, "/api/v1/me", nil))
	if !slices.Equal(groups, []string{"developers", "prod-approvers"}) {
		t.Fatalf("groups %v", groups)
	}

	// An admin removing the group takes it off the token at once; a later assignment shows up as well.
	if _, err := h.g.dir.ChangeGroups(t.Context(), GroupChange{Provider: "google", Email: "bob@example.com", Remove: []string{"prod-approvers"}, By: "oidc:eve", Reason: "left", At: h.g.clock.now()}); err != nil {
		t.Fatal(err)
	}
	h.g.assign(t, "bob@example.com", "revokers")
	groups, _ = tokenMe(t, h.bearer(t, c.Secret, http.MethodGet, "/api/v1/me", nil))
	if !slices.Equal(groups, []string{"developers", "revokers"}) {
		t.Fatalf("groups after change %v", groups)
	}

	// IdP groups are those of the last sign-in or re-check.
	if err := h.g.dir.Seen(t.Context(), UserSeen{Provider: "google", Subject: "idp:google:bob", Email: "bob@example.com", EmailVerified: true, At: h.g.clock.now()}); err != nil {
		t.Fatal(err)
	}
	groups, _ = tokenMe(t, h.bearer(t, c.Secret, http.MethodGet, "/api/v1/me", nil))
	if !slices.Equal(groups, []string{"revokers"}) {
		t.Fatalf("groups after IdP change %v", groups)
	}

	// require_group: no group left ends the token like it ends a session.
	if _, err := h.g.dir.ChangeGroups(t.Context(), GroupChange{Provider: "google", Subject: "idp:google:bob", Remove: []string{"revokers"}, By: "oidc:eve", Reason: "left", At: h.g.clock.now()}); err != nil {
		t.Fatal(err)
	}
	if w := h.status(c.Secret); w != http.StatusUnauthorized {
		t.Fatalf("token without groups: %d", w)
	}
}

func TestPersonalTokenLastUsedAndExpiry(t *testing.T) {
	h := newTokenHarness(t)
	bob := h.signIn(t, "bob", "bob@example.com", "developers")
	c := h.create(t, bob, map[string]any{"name": "ci", "expires_in_days": 2})
	h.bearer(t, c.Secret, http.MethodGet, "/api/v1/me", nil)
	first := *h.store.rows[0].LastUsedAt
	h.g.clock.advance(30 * time.Second)
	h.bearer(t, c.Secret, http.MethodGet, "/api/v1/me", nil)
	if !h.store.rows[0].LastUsedAt.Equal(first) {
		t.Fatal("last_used_at written more than once a minute")
	}
	h.g.clock.advance(time.Minute)
	h.bearer(t, c.Secret, http.MethodGet, "/api/v1/me", nil)
	if h.store.rows[0].LastUsedAt.Equal(first) {
		t.Fatal("last_used_at not advanced")
	}
	h.g.clock.advance(2 * day)
	if w := h.status(c.Secret); w != http.StatusUnauthorized {
		t.Fatalf("expired token: %d", w)
	}
}

func TestPersonalTokenCreateLimits(t *testing.T) {
	h := newTokenHarness(t)
	bob := h.signIn(t, "bob", "bob@example.com", "developers")
	for name, body := range map[string]map[string]any{
		"no name":      {"name": ""},
		"blank name":   {"name": "   "},
		"too long":     {"name": "x", "expires_in_days": 181},
		"zero days":    {"name": "x", "expires_in_days": 0},
		"unknown key":  {"name": "x", "scopes": []string{"all"}},
		"control char": {"name": "a\x01b"},
	} {
		if w := h.do(t, bob, http.MethodPost, "/api/v1/me/tokens", body, true); w.Code != http.StatusBadRequest {
			t.Errorf("%s: %d %s", name, w.Code, w.Body)
		}
	}
	for range 3 {
		h.create(t, bob, map[string]any{"name": "x"})
	}
	w := h.do(t, bob, http.MethodPost, "/api/v1/me/tokens", map[string]any{"name": "x"})
	if w.Code != http.StatusConflict || errCode(t, w) != "too_many_tokens" {
		t.Fatalf("over the limit: %d %s", w.Code, w.Body)
	}
}

func TestPersonalTokenCannotManageSessionsOrTokens(t *testing.T) {
	h := newTokenHarness(t)
	eve := h.signIn(t, "eve", "eve@example.com", "admins")
	c := h.create(t, eve, map[string]any{"name": "cli"})

	if _, admin := tokenMe(t, h.bearer(t, c.Secret, http.MethodGet, "/api/v1/me", nil)); admin {
		t.Fatal("token reports admin")
	}
	for _, tc := range []struct{ method, path string }{
		{http.MethodPost, "/api/v1/me/tokens"},
		{http.MethodGet, "/api/v1/me/sessions"},
		{http.MethodGet, "/api/v1/admin/users"},
		{http.MethodGet, "/api/v1/admin/tokens"},
	} {
		var body any
		if tc.method == http.MethodPost {
			body = map[string]any{"name": "minted by a token"}
		}
		if w := h.bearer(t, c.Secret, tc.method, tc.path, body); w.Code != http.StatusForbidden {
			t.Errorf("%s %s through a token: %d", tc.method, tc.path, w.Code)
		}
	}

	w := h.bearer(t, c.Secret, http.MethodGet, "/api/v1/me/tokens", nil)
	var list struct{ Tokens []tokenView }
	_ = json.Unmarshal(w.Body.Bytes(), &list)
	if w.Code != http.StatusOK || len(list.Tokens) != 1 || !list.Tokens[0].Current {
		t.Fatalf("list through token: %d %s", w.Code, w.Body)
	}
	if w := h.bearer(t, c.Secret, http.MethodPost, "/api/v1/me/tokens/revoke", map[string]any{"id": c.Token.ID}); w.Code != http.StatusOK {
		t.Fatalf("self revoke: %d %s", w.Code, w.Body)
	}
	if w := h.status(c.Secret); w != http.StatusUnauthorized {
		t.Fatalf("revoked token: %d", w)
	}
	if got := len(h.store.Events); got != 2 || h.store.Events[0].Action != AuditTokenCreate || h.store.Events[1].Action != AuditTokenRevoke {
		t.Fatalf("events %+v", h.store.Events)
	}
}

func TestPersonalTokenRevokeOwnOnly(t *testing.T) {
	h := newTokenHarness(t)
	bob := h.signIn(t, "bob", "bob@example.com", "developers")
	dana := h.signIn(t, "dana", "dana@example.com", "developers")
	c := h.create(t, bob, map[string]any{"name": "bob"})

	if w := h.do(t, dana, http.MethodPost, "/api/v1/me/tokens/revoke", map[string]any{"id": c.Token.ID}); w.Code != http.StatusNotFound {
		t.Fatalf("revoke someone else's token: %d", w.Code)
	}
	w := h.do(t, dana, http.MethodGet, "/api/v1/me/tokens", nil)
	if !strings.Contains(w.Body.String(), `"tokens":[]`) {
		t.Fatalf("dana sees %s", w.Body)
	}
	if w := h.do(t, bob, http.MethodPost, "/api/v1/me/tokens/revoke", map[string]any{"id": c.Token.ID}); w.Code != http.StatusOK {
		t.Fatalf("revoke: %d %s", w.Code, w.Body)
	}
	if w := h.do(t, bob, http.MethodPost, "/api/v1/me/tokens/revoke", map[string]any{"id": c.Token.ID}); w.Code != http.StatusNotFound {
		t.Fatalf("second revoke: %d", w.Code)
	}
}

func TestAdminTokens(t *testing.T) {
	h := newTokenHarness(t)
	eve := h.signIn(t, "eve", "eve@example.com", "admins")
	bob := h.signIn(t, "bob", "bob@example.com", "developers")
	c := h.create(t, bob, map[string]any{"name": "bob laptop"})
	h.create(t, eve, map[string]any{"name": "eve"})

	if w := h.do(t, bob, http.MethodGet, "/api/v1/admin/tokens", nil); w.Code != http.StatusForbidden {
		t.Fatalf("non-admin list: %d", w.Code)
	}
	if w := h.do(t, bob, http.MethodPost, "/api/v1/admin/tokens/revoke", map[string]any{"id": c.Token.ID}); w.Code != http.StatusForbidden {
		t.Fatalf("non-admin revoke: %d", w.Code)
	}
	w := h.do(t, eve, http.MethodGet, "/api/v1/admin/tokens?subject=idp:google:bob", nil)
	var list struct{ Tokens []tokenView }
	_ = json.Unmarshal(w.Body.Bytes(), &list)
	if len(list.Tokens) != 1 || list.Tokens[0].ID != c.Token.ID {
		t.Fatalf("admin list: %s", w.Body)
	}
	w = h.do(t, eve, http.MethodGet, "/api/v1/admin/tokens", nil)
	_ = json.Unmarshal(w.Body.Bytes(), &list)
	if len(list.Tokens) != 2 {
		t.Fatalf("admin list all: %s", w.Body)
	}
	if w := h.do(t, eve, http.MethodPost, "/api/v1/admin/tokens/revoke", map[string]any{"id": c.Token.ID, "reason": "laptop lost"}); w.Code != http.StatusOK {
		t.Fatalf("admin revoke: %d %s", w.Code, w.Body)
	}
	if w := h.status(c.Secret); w != http.StatusUnauthorized {
		t.Fatalf("admin-revoked token: %d", w)
	}
	last := h.store.Events[len(h.store.Events)-1]
	if last.Action != AuditTokenAdminRevoke || last.Actor != "idp:google:eve" || last.Reason != "laptop lost" {
		t.Fatalf("event %+v", last)
	}
}

func TestPersonalTokenUnknownOwnerOrProvider(t *testing.T) {
	h := newTokenHarness(t)
	bob := h.signIn(t, "bob", "bob@example.com", "developers")
	c := h.create(t, bob, map[string]any{"name": "x"})

	h.pt.Providers = func(string) (TokenGroupResolver, bool) { return nil, false }
	if w := h.status(c.Secret); w != http.StatusUnauthorized {
		t.Fatalf("provider gone: %d", w)
	}
	h.pt.Providers = func(id string) (TokenGroupResolver, bool) {
		r, ok := h.g.sm.Refreshers[id].(TokenGroupResolver)
		return r, ok
	}
	h.store.Directory = NewMemoryDirectory(nil)
	if w := h.status(c.Secret); w != http.StatusUnauthorized {
		t.Fatalf("unknown identity: %d", w)
	}
}

func TestStaticTokensStillWorkBesidePersonal(t *testing.T) {
	h := newTokenHarness(t)
	static := NewMemTokenStore()
	tok, _ := GenerateToken()
	_ = static.Put(t.Context(), TokenRecord{Hash: HashToken(tok), Principal: core.Principal{Subject: "token:ci", Groups: []string{"readers"}}})
	h.rt.Auth.Tokens = static
	w := h.bearer(t, tok, http.MethodGet, "/api/v1/me", nil)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"kind":"token"`) || !strings.Contains(w.Body.String(), `"subject":"token:ci"`) {
		t.Fatalf("static token: %d %s", w.Code, w.Body)
	}
	if w := h.bearer(t, tok, http.MethodGet, "/api/v1/me/tokens", nil); w.Code != http.StatusForbidden {
		t.Fatalf("static token lists personal tokens: %d", w.Code)
	}
}
