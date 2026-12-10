//go:build integration

package pgsession_test

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"

	"github.com/BlackWebWolf/yardlock/internal/audit"
	"github.com/BlackWebWolf/yardlock/internal/auth"
	"github.com/BlackWebWolf/yardlock/internal/auth/pgsession"
)

// fakeGoogle serves discovery, JWKS and the token endpoint like accounts.google.com: hd and
// email_verified claims, no groups claim, a refresh token that is not rotated.
type fakeGoogle struct {
	srv *httptest.Server
	key *rsa.PrivateKey

	mu         sync.Mutex
	nonces     map[string]string // code -> nonce
	hd         string
	sub, email string
}

func newFakeGoogle(t *testing.T) *fakeGoogle {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeGoogle{key: k, nonces: map[string]string{}, hd: "example.com", sub: "1001", email: "bob@example.com"}
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer": f.srv.URL, "authorization_endpoint": f.srv.URL + "/auth", "token_endpoint": f.srv.URL + "/token",
			"userinfo_endpoint": f.srv.URL + "/userinfo", "jwks_uri": f.srv.URL + "/jwks", "id_token_signing_alg_values_supported": []string{"RS256"},
		})
	})
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &k.PublicKey, KeyID: "g1", Algorithm: "RS256", Use: "sig"}}})
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		w.Header().Set("Content-Type", "application/json")
		out := map[string]any{"access_token": "at", "token_type": "Bearer", "expires_in": 3600}
		switch r.PostForm.Get("grant_type") {
		case "authorization_code":
			f.mu.Lock()
			nonce, ok := f.nonces[r.PostForm.Get("code")]
			f.mu.Unlock()
			if !ok {
				w.WriteHeader(http.StatusBadRequest)
				_, _ = w.Write([]byte(`{"error":"invalid_grant"}`))
				return
			}
			out["id_token"], out["refresh_token"] = f.idToken(t, nonce), "google-rt"
		case "refresh_token":
			if r.PostForm.Get("refresh_token") != "google-rt" {
				w.WriteHeader(http.StatusBadRequest)
				_, _ = w.Write([]byte(`{"error":"invalid_grant"}`))
				return
			}
			out["id_token"] = f.idToken(t, "")
		}
		_ = json.NewEncoder(w).Encode(out)
	})
	f.srv = httptest.NewServer(mux)
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeGoogle) idToken(t *testing.T, nonce string) string {
	s, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: f.key}, (&jose.SignerOptions{}).WithType("JWT").WithHeader("kid", "g1"))
	if err != nil {
		t.Error(err)
	}
	f.mu.Lock()
	hd, sub, email := f.hd, f.sub, f.email
	f.mu.Unlock()
	now := time.Now()
	c := map[string]any{"iss": f.srv.URL, "sub": sub, "aud": "google-client", "iat": now.Unix(), "exp": now.Add(time.Hour).Unix(),
		"email": email, "email_verified": true, "name": "Bob"}
	if nonce != "" {
		c["nonce"] = nonce
	}
	if hd != "" {
		c["hd"] = hd
	}
	raw, err := jwt.Signed(s).Claims(c).Serialize()
	if err != nil {
		t.Error(err)
	}
	return raw
}

// TestGoogleSignInEndToEnd: pre-assignment by email, sign-in through the fake Google issuer, group re-check
// via refresh, immediate removal, and the audit trail, against Postgres with the gateway role.
func TestGoogleSignInEndToEnd(t *testing.T) {
	e := setup(t)
	g := newFakeGoogle(t)
	dir := &pgsession.Directory{Pool: e.gw, Audit: audit.AppendTx}
	l, err := auth.NewOIDCLogin(ctx, auth.OIDCConfig{
		ID: "google", Name: "Google", Kind: auth.KindGoogle, Issuer: g.srv.URL, ClientID: "google-client", ClientSecret: "s",
		RedirectURL: "https://yardlock.example/auth/callback", AllowedHostedDomains: []string{"example.com"}, RequireGroup: true,
		Directory: dir, Sessions: e.sm,
	})
	if err != nil {
		t.Fatal(err)
	}
	signIn := func() *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		l.Login(w, httptest.NewRequest(http.MethodGet, "https://yardlock.example/auth/login", nil))
		loc, _ := url.Parse(w.Header().Get("Location"))
		q := loc.Query()
		if q.Get("access_type") != "offline" || q.Get("prompt") != "consent" || q.Get("code_challenge") == "" {
			t.Fatalf("authorization URL %s", loc)
		}
		g.mu.Lock()
		g.nonces["c1"] = q.Get("nonce")
		g.mu.Unlock()
		r := httptest.NewRequest(http.MethodGet, "https://yardlock.example/auth/callback?code=c1&state="+q.Get("state"), nil)
		r.AddCookie(w.Result().Cookies()[0])
		cw := httptest.NewRecorder()
		l.Callback(cw, r)
		return cw
	}

	if w := signIn(); w.Header().Get("Location") != "/?login_error=no_groups" {
		t.Fatalf("sign-in without a group: %d %q", w.Code, w.Header().Get("Location"))
	}
	at := e.clock.now()
	if res, err := dir.ChangeGroups(ctx, auth.GroupChange{Provider: "google", Email: "bob@example.com", Add: []string{"prod-approvers", "dev"}, By: "oidc:eve", Reason: "on-call", At: at}); err != nil || len(res.Added) != 2 {
		t.Fatalf("assign: %+v %v", res, err)
	}
	if res, _ := dir.ChangeGroups(ctx, auth.GroupChange{Provider: "google", Email: "bob@example.com", Add: []string{"dev"}, By: "oidc:eve", Reason: "again", At: at}); len(res.Added) != 0 {
		t.Fatal("duplicate assignment added")
	}
	w := signIn()
	var cookie string
	for _, c := range w.Result().Cookies() {
		if c.Name == auth.SessionCookie {
			cookie = c.Value
		}
	}
	if cookie == "" {
		t.Fatalf("no session: %d %q", w.Code, w.Header().Get("Location"))
	}
	p, err := e.sm.Resolve(ctx, cookie)
	if err != nil || p.Subject != "idp:google:1001" || !slices.Equal(p.Groups, []string{"dev", "prod-approvers"}) {
		t.Fatalf("principal %+v %v", p, err)
	}
	var provider string
	if err := e.owner.QueryRow(ctx, `SELECT provider FROM sessions`).Scan(&provider); err != nil || provider != "google" {
		t.Fatalf("session provider %q %v", provider, err)
	}

	e.clock.advance(6 * time.Minute)
	if p, err := e.sm.Resolve(ctx, cookie); err != nil || len(p.Groups) != 2 {
		t.Fatalf("re-check: %+v %v", p, err)
	}

	if res, err := dir.ChangeGroups(ctx, auth.GroupChange{Provider: "google", Subject: "idp:google:1001", Remove: []string{"prod-approvers"}, By: "oidc:eve", Reason: "rotation over", At: e.clock.now()}); err != nil || res.Sessions != 1 {
		t.Fatalf("remove: %+v %v", res, err)
	}
	if p, err := e.sm.Resolve(ctx, cookie); err != nil || !slices.Equal(p.Groups, []string{"dev"}) {
		t.Fatalf("after removal: %+v %v", p, err)
	}
	if res, err := dir.ChangeGroups(ctx, auth.GroupChange{Provider: "google", Subject: "idp:google:1001", Remove: []string{"prod-approvers"}, By: "oidc:eve", Reason: "x", At: at}); err != nil || len(res.Removed) != 0 {
		t.Fatalf("second removal: %+v %v", res, err)
	}

	users, err := dir.Users(ctx, "BOB", 10)
	if err != nil || len(users) != 1 || users[0].Subject != "idp:google:1001" || len(users[0].Assignments) != 1 || users[0].Display != "Bob" {
		t.Fatalf("users %+v %v", users, err)
	}
	if prov, email, ok, err := dir.Identity(ctx, "idp:google:1001"); !ok || err != nil || prov != "google" || email != "bob@example.com" {
		t.Fatalf("identity %q %q %v %v", prov, email, ok, err)
	}
	if _, err := dir.ChangeGroups(ctx, auth.GroupChange{Provider: "google", Email: "new@example.com", Add: []string{"dev"}, By: "oidc:eve", Reason: "joiner", At: at}); err != nil {
		t.Fatal(err)
	}
	if users, _ := dir.Users(ctx, "new@", 10); len(users) != 1 || users[0].Subject != "" || len(users[0].Assignments) != 1 {
		t.Fatalf("pending user %+v", users)
	}
	evs, err := dir.Events(ctx, "google", "bob@example.com", "idp:google:1001", 10)
	if err != nil || len(evs) != 3 || evs[0].Action != auth.AuditGroupRemove || evs[0].Data["reason"] != "rotation over" {
		t.Fatalf("events %+v %v", evs, err)
	}
	if got := strings.Join(e.actions(t), ","); !strings.Contains(got, "user.group_assign,user.group_assign,session.login,user.group_remove") {
		t.Fatalf("audit actions %s", got)
	}
	if err := audit.New(e.gw).Verify(ctx, 1, 0); err != nil {
		t.Fatalf("audit chain: %v", err)
	}

	g.mu.Lock()
	g.hd = "other.example"
	g.mu.Unlock()
	e.clock.advance(6 * time.Minute)
	if _, err := e.sm.Resolve(ctx, cookie); err == nil {
		t.Fatal("session survived a hosted-domain change at re-check")
	}
}
