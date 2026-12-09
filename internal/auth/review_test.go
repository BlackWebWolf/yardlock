package auth

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"

	"github.com/BlackWebWolf/yardlock/internal/core"
)

type jwksServer struct {
	srv     *httptest.Server
	fetches atomic.Int32
	mu      sync.Mutex
	set     jose.JSONWebKeySet
	status  int
	body    []byte
}

func newJWKSServer(t *testing.T, keys ...jose.JSONWebKey) *jwksServer {
	t.Helper()
	j := &jwksServer{set: jose.JSONWebKeySet{Keys: keys}, status: http.StatusOK}
	j.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/oauth/discovery/keys" {
			http.NotFound(w, r)
			return
		}
		j.fetches.Add(1)
		j.mu.Lock()
		defer j.mu.Unlock()
		if j.status != http.StatusOK {
			w.WriteHeader(j.status)
			return
		}
		if j.body != nil {
			_, _ = w.Write(j.body)
			return
		}
		_ = json.NewEncoder(w).Encode(j.set)
	}))
	t.Cleanup(j.srv.Close)
	return j
}

type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *fakeClock) Now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *fakeClock) Add(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

func newVerifier(t *testing.T, issuer string, clk *fakeClock) *JWTVerifier {
	t.Helper()
	cfg := JWTConfig{Issuer: issuer, Audience: testAud, Namespaces: []string{"g"}, Groups: []string{"pipeline"}}
	if clk != nil {
		cfg.Now = clk.Now
	}
	v, err := NewJWTVerifier(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func claimsAt(issuer string, now time.Time) claims {
	return claims{
		Claims: jwt.Claims{
			Issuer: issuer, Subject: "project_path:g/p:ref_type:branch:ref:main", Audience: jwt.Audience{testAud},
			Expiry: jwt.NewNumericDate(now.Add(time.Hour)), NotBefore: jwt.NewNumericDate(now.Add(-time.Minute)),
			IssuedAt: jwt.NewNumericDate(now.Add(-time.Minute)),
		},
		ProjectID: "7", ProjectPath: "g/p", PipelineID: "42", Ref: "main",
	}
}

func rsaKey(t *testing.T, bits int) *rsa.PrivateKey {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func TestJWTConfigValidation(t *testing.T) {
	base := JWTConfig{Issuer: "https://gitlab.example.com", Audience: testAud, Namespaces: []string{"g"}}
	if _, err := NewJWTVerifier(base); err != nil {
		t.Fatalf("valid config rejected: %v", err)
	}
	bad := map[string]func(*JWTConfig){
		"no namespaces":      func(c *JWTConfig) { c.Namespaces = nil },
		"slash namespace":    func(c *JWTConfig) { c.Namespaces = []string{"g/"} },
		"plain http issuer":  func(c *JWTConfig) { c.Issuer = "http://gitlab.example.com" },
		"issuer with query":  func(c *JWTConfig) { c.Issuer = "https://gitlab.example.com?x=1" },
		"negative leeway":    func(c *JWTConfig) { c.Leeway = -time.Second },
		"huge leeway":        func(c *JWTConfig) { c.Leeway = time.Hour },
		"missing audience":   func(c *JWTConfig) { c.Audience = "" },
		"relative issuer":    func(c *JWTConfig) { c.Issuer = "gitlab.example.com" },
		"userinfo in issuer": func(c *JWTConfig) { c.Issuer = "https://a@gitlab.example.com" },
	}
	for name, mut := range bad {
		t.Run(name, func(t *testing.T) {
			c := base
			mut(&c)
			if _, err := NewJWTVerifier(c); err == nil {
				t.Fatal("config accepted")
			}
		})
	}
}

func TestJWTNamespaceAllowlistAndProjectID(t *testing.T) {
	key := rsaKey(t, 2048)
	j := newJWKSServer(t, jose.JSONWebKey{Key: &key.PublicKey, KeyID: "k1", Algorithm: "RS256", Use: "sig"})
	v := newVerifier(t, j.srv.URL, nil)
	now := time.Now()

	ok := claimsAt(j.srv.URL, now)
	ok.ProjectPath = "g/sub/p"
	if p, _, err := v.Verify(t.Context(), signJWT(t, jose.RS256, key, "k1", ok)); err != nil || p.Subject != "gitlab:project/7" {
		t.Fatalf("nested project rejected: %+v %v", p, err)
	}
	for name, path := range map[string]string{"foreign namespace": "evil/p", "prefix without boundary": "gx/p"} {
		t.Run(name, func(t *testing.T) {
			c := claimsAt(j.srv.URL, now)
			c.ProjectPath = path
			if _, _, err := v.Verify(t.Context(), signJWT(t, jose.RS256, key, "k1", c)); err == nil {
				t.Fatal("project outside allowlist accepted")
			}
		})
	}
	t.Run("missing project_id", func(t *testing.T) {
		c := claimsAt(j.srv.URL, now)
		c.ProjectID = ""
		if _, _, err := v.Verify(t.Context(), signJWT(t, jose.RS256, key, "k1", c)); err == nil {
			t.Fatal("token without project_id accepted")
		}
	})
}

func TestJWTAlgorithmAndKeyPinning(t *testing.T) {
	rk := rsaKey(t, 2048)
	weak := rsaKey(t, 1024)
	other := rsaKey(t, 2048)
	ek, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	j := newJWKSServer(t,
		jose.JSONWebKey{Key: &rk.PublicKey, KeyID: "rsa", Algorithm: "RS256", Use: "sig"},
		jose.JSONWebKey{Key: &ek.PublicKey, KeyID: "ec", Algorithm: "ES256", Use: "sig"},
		jose.JSONWebKey{Key: &weak.PublicKey, KeyID: "weak", Algorithm: "RS256", Use: "sig"},
		jose.JSONWebKey{Key: &other.PublicKey, KeyID: "ps", Algorithm: "PS256", Use: "sig"},
		jose.JSONWebKey{Key: &other.PublicKey, KeyID: "enc", Use: "enc"},
	)
	v := newVerifier(t, j.srv.URL, nil)
	c := claimsAt(j.srv.URL, time.Now())

	if _, _, err := v.Verify(t.Context(), signJWT(t, jose.ES256, ek, "ec", c)); err != nil {
		t.Fatalf("ES256 rejected: %v", err)
	}
	if _, _, err := v.Verify(t.Context(), signJWT(t, jose.RS256, rk, "rsa", c)); err != nil {
		t.Fatalf("RS256 rejected: %v", err)
	}
	cases := map[string]string{
		"rs256 header on ec key":    signJWT(t, jose.RS256, rk, "ec", c),
		"weak rsa key":              signJWT(t, jose.RS256, weak, "weak", c),
		"jwk alg differs":           signJWT(t, jose.RS256, other, "ps", c),
		"enc key":                   signJWT(t, jose.RS256, other, "enc", c),
		"ps256 not allowed":         signJWT(t, jose.PS256, other, "ps", c),
		"es384 not allowed":         signES384(t, c),
		"missing kid matches empty": signJWT(t, jose.RS256, rk, "", c),
	}
	for name, tok := range cases {
		t.Run(name, func(t *testing.T) {
			if _, _, err := v.Verify(t.Context(), tok); err == nil {
				t.Fatal("token accepted")
			}
		})
	}
}

func signES384(t *testing.T, c claims) string {
	k, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return signJWT(t, jose.ES384, k, "ec", c)
}

func TestJWTTimeClaimsWithInjectedClock(t *testing.T) {
	key := rsaKey(t, 2048)
	j := newJWKSServer(t, jose.JSONWebKey{Key: &key.PublicKey, KeyID: "k1", Algorithm: "RS256", Use: "sig"})
	clk := &fakeClock{t: time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)}
	v := newVerifier(t, j.srv.URL, clk)
	base := claimsAt(j.srv.URL, clk.Now())

	withinLeeway := base
	withinLeeway.Expiry = jwt.NewNumericDate(clk.Now().Add(-10 * time.Second))
	if _, _, err := v.Verify(t.Context(), signJWT(t, jose.RS256, key, "k1", withinLeeway)); err != nil {
		t.Fatalf("exp within leeway rejected: %v", err)
	}
	pastLeeway := base
	pastLeeway.Expiry = jwt.NewNumericDate(clk.Now().Add(-time.Minute))
	futureIat := base
	futureIat.IssuedAt = jwt.NewNumericDate(clk.Now().Add(5 * time.Minute))
	futureNbf := base
	futureNbf.NotBefore = jwt.NewNumericDate(clk.Now().Add(5 * time.Minute))
	for name, c := range map[string]claims{"exp past leeway": pastLeeway, "iat in future": futureIat, "nbf in future": futureNbf} {
		t.Run(name, func(t *testing.T) {
			if _, _, err := v.Verify(t.Context(), signJWT(t, jose.RS256, key, "k1", c)); err == nil {
				t.Fatal("token accepted")
			}
		})
	}
}

func TestJWKSRefetchRateLimited(t *testing.T) {
	key := rsaKey(t, 2048)
	j := newJWKSServer(t, jose.JSONWebKey{Key: &key.PublicKey, KeyID: "k1", Algorithm: "RS256", Use: "sig"})
	clk := &fakeClock{t: time.Now()}
	v := newVerifier(t, j.srv.URL, clk)
	c := claimsAt(j.srv.URL, clk.Now())

	if _, _, err := v.Verify(t.Context(), signJWT(t, jose.RS256, key, "k1", c)); err != nil {
		t.Fatal(err)
	}
	for range 20 {
		_, _, _ = v.Verify(t.Context(), signJWT(t, jose.RS256, key, "unknown", c))
	}
	if n := j.fetches.Load(); n != 1 {
		t.Fatalf("unknown kids caused %d fetches, want 1", n)
	}

	rotated := rsaKey(t, 2048)
	j.mu.Lock()
	j.set.Keys = append(j.set.Keys, jose.JSONWebKey{Key: &rotated.PublicKey, KeyID: "k2", Algorithm: "RS256", Use: "sig"})
	j.mu.Unlock()
	clk.Add(jwksMinRefresh)
	if _, _, err := v.Verify(t.Context(), signJWT(t, jose.RS256, rotated, "k2", c)); err != nil {
		t.Fatalf("rotated key not picked up: %v", err)
	}
	if n := j.fetches.Load(); n != 2 {
		t.Fatalf("fetches %d, want 2", n)
	}
}

func TestJWKSFailedFetchIsRateLimited(t *testing.T) {
	key := rsaKey(t, 2048)
	j := newJWKSServer(t)
	j.status = http.StatusInternalServerError
	clk := &fakeClock{t: time.Now()}
	v := newVerifier(t, j.srv.URL, clk)
	tok := signJWT(t, jose.RS256, key, "k1", claimsAt(j.srv.URL, clk.Now()))
	for range 20 {
		if _, _, err := v.Verify(t.Context(), tok); err == nil {
			t.Fatal("accepted without keys")
		}
	}
	if n := j.fetches.Load(); n != 1 {
		t.Fatalf("failing JWKS fetched %d times, want 1", n)
	}
}

func TestJWKSRedirectNotFollowed(t *testing.T) {
	evilKey := rsaKey(t, 2048)
	evil := newJWKSServer(t, jose.JSONWebKey{Key: &evilKey.PublicKey, KeyID: "k1", Algorithm: "RS256", Use: "sig"})
	redir := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, evil.srv.URL+r.URL.Path, http.StatusFound)
	}))
	t.Cleanup(redir.Close)
	v := newVerifier(t, redir.URL, nil)
	if _, _, err := v.Verify(t.Context(), signJWT(t, jose.RS256, evilKey, "k1", claimsAt(redir.URL, time.Now()))); err == nil {
		t.Fatal("key served via redirect accepted")
	}
	if evil.fetches.Load() != 0 {
		t.Fatal("redirect followed")
	}
}

func TestJWKSOversizedRejected(t *testing.T) {
	key := rsaKey(t, 2048)
	j := newJWKSServer(t)
	set, _ := json.Marshal(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &key.PublicKey, KeyID: "k1", Algorithm: "RS256", Use: "sig"}}})
	j.body = append(set, []byte(strings.Repeat(" ", jwksMaxBody))...)
	v := newVerifier(t, j.srv.URL, nil)
	if _, _, err := v.Verify(t.Context(), signJWT(t, jose.RS256, key, "k1", claimsAt(j.srv.URL, time.Now()))); err == nil {
		t.Fatal("oversized JWKS accepted")
	}
}

func TestSessionKeyRotationAndBounds(t *testing.T) {
	oldKey, newKey := make([]byte, 32), make([]byte, 32)
	newKey[0] = 1
	store := NewMemorySessionStore()
	old, _ := NewSessionManager(store, oldKey, time.Hour)
	v, _ := old.Issue(t.Context(), core.Principal{Subject: "oidc:a"}, "", "")

	rotated, err := NewSessionManager(store, newKey, time.Hour, oldKey)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rotated.Resolve(t.Context(), v); err != nil {
		t.Fatalf("session signed with previous key rejected: %v", err)
	}
	dropped, _ := NewSessionManager(store, newKey, time.Hour)
	if _, err := dropped.Resolve(t.Context(), v); err == nil {
		t.Fatal("session signed with retired key accepted")
	}

	if _, err := NewSessionManager(NewMemorySessionStore(), newKey, time.Hour, []byte("short")); err == nil {
		t.Fatal("short previous key accepted")
	}
	for _, ttl := range []time.Duration{0, -time.Minute, 25 * time.Hour} {
		if _, err := NewSessionManager(NewMemorySessionStore(), newKey, ttl); err == nil {
			t.Fatalf("ttl %v accepted", ttl)
		}
	}
}

func TestSessionCookieFlags(t *testing.T) {
	sm, _ := NewSessionManager(NewMemorySessionStore(), make([]byte, 32), time.Hour)
	w := httptest.NewRecorder()
	if err := sm.Start(w, httptest.NewRequest(http.MethodGet, "/", nil), DefaultProvider, core.Principal{Subject: "oidc:a"}, ""); err != nil {
		t.Fatal(err)
	}
	c := w.Result().Cookies()[0]
	if c.Name != "__Host-yardlock_session" || !c.Secure || !c.HttpOnly || c.Path != "/" || c.Domain != "" || c.SameSite != http.SameSiteLaxMode {
		t.Fatalf("bad cookie %+v", c)
	}
	sm.Secure = false
	if sm.CookieName() != InsecureSessionCookie {
		t.Fatal("__Host- prefix used without Secure")
	}
}

func TestMiddlewareCSRFAndPrecedence(t *testing.T) {
	store := NewMemTokenStore()
	tok, _ := GenerateToken()
	_ = store.Put(t.Context(), TokenRecord{Hash: HashToken(tok), Principal: core.Principal{Subject: "token:a", Groups: []string{"admin"}}})
	sm, _ := NewSessionManager(NewMemorySessionStore(), make([]byte, 32), time.Hour)
	sess, _ := sm.Issue(t.Context(), core.Principal{Subject: "oidc:alice", Groups: []string{"admin"}}, "", "")
	a := &Authenticator{Tokens: store, Sessions: sm}
	var got string
	h := a.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p, _ := PrincipalFrom(r.Context())
		got = p.Subject
	}))
	do := func(method, site string, bearer string) int {
		r := httptest.NewRequest(method, "https://yardlock.example/api/requests", nil)
		r.AddCookie(&http.Cookie{Name: SessionCookie, Value: sess})
		if site != "" {
			r.Header.Set("Sec-Fetch-Site", site)
		}
		if bearer != "" {
			r.Header.Set("Authorization", "Bearer "+bearer)
		}
		w := httptest.NewRecorder()
		got = ""
		h.ServeHTTP(w, r)
		return w.Code
	}
	cases := []struct {
		name, method, site, bearer string
		want                       int
		subject                    string
	}{
		{"cookie POST cross-site", http.MethodPost, "cross-site", "", http.StatusForbidden, ""},
		{"cookie POST same-site sibling", http.MethodPost, "same-site", "", http.StatusForbidden, ""},
		{"cookie DELETE cross-site", http.MethodDelete, "cross-site", "", http.StatusForbidden, ""},
		{"cookie POST same-origin", http.MethodPost, "same-origin", "", http.StatusOK, "oidc:alice"},
		{"cookie GET cross-site", http.MethodGet, "cross-site", "", http.StatusOK, "oidc:alice"},
		{"bearer POST cross-site", http.MethodPost, "cross-site", tok, http.StatusOK, "token:a"},
		{"invalid bearer does not fall back to cookie", http.MethodGet, "same-origin", "ylk_bogus", http.StatusUnauthorized, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if c := do(tc.method, tc.site, tc.bearer); c != tc.want || got != tc.subject {
				t.Fatalf("got %d %q, want %d %q", c, got, tc.want, tc.subject)
			}
		})
	}
}
