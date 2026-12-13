package auth

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"

	"github.com/BlackWebWolf/yardlock/internal/core"
)

const testAud = "yardlock"

type fixture struct {
	key    *rsa.PrivateKey
	srv    *httptest.Server
	v      *JWTVerifier
	issuer string
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	set := jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &key.PublicKey, KeyID: "k1", Algorithm: "RS256", Use: "sig"}}}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/oauth/discovery/keys" {
			http.NotFound(w, r)
			return
		}
		_ = json.NewEncoder(w).Encode(set)
	}))
	t.Cleanup(srv.Close)
	v, err := NewJWTVerifier(JWTConfig{Issuer: srv.URL, Audience: testAud, Namespaces: []string{"g"}, Groups: []string{"pipeline"}})
	if err != nil {
		t.Fatal(err)
	}
	return &fixture{key: key, srv: srv, v: v, issuer: srv.URL}
}

type claims struct {
	jwt.Claims
	ProjectID      string `json:"project_id,omitempty"`
	ProjectPath    string `json:"project_path"`
	PipelineID     string `json:"pipeline_id"`
	PipelineSource string `json:"pipeline_source,omitempty"`
	Ref            string `json:"ref"`
	RefType        string `json:"ref_type,omitempty"`
	RefProtected   string `json:"ref_protected,omitempty"`
}

func (f *fixture) claims() claims {
	now := time.Now()
	return claims{
		Claims: jwt.Claims{
			Issuer: f.issuer, Subject: "project_path:g/p:ref_type:branch:ref:main", Audience: jwt.Audience{testAud},
			Expiry: jwt.NewNumericDate(now.Add(time.Hour)), NotBefore: jwt.NewNumericDate(now.Add(-time.Minute)),
		},
		ProjectID: "7", ProjectPath: "g/p", PipelineID: "42", PipelineSource: "push",
		Ref: "main", RefType: "branch", RefProtected: "true",
	}
}

func signJWT(t *testing.T, alg jose.SignatureAlgorithm, key any, kid string, c claims) string {
	t.Helper()
	opts := (&jose.SignerOptions{}).WithType("JWT").WithHeader("kid", kid)
	s, err := jose.NewSigner(jose.SigningKey{Algorithm: alg, Key: key}, opts)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := jwt.Signed(s).Claims(c).Serialize()
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func TestJWTVerify(t *testing.T) {
	f := newFixture(t)
	ctx := t.Context()

	p, info, err := f.v.Verify(ctx, signJWT(t, jose.RS256, f.key, "k1", f.claims()))
	if err != nil {
		t.Fatalf("valid token rejected: %v", err)
	}
	if p.Kind != core.PrincipalPipeline || p.Subject != "gitlab:project/7" || p.Display != "g/p" || info.PipelineID != "42" || info.Ref != "main" ||
		info.ProjectPath != "g/p" || info.ProjectID != "7" || !info.RefProtected || info.PipelineSource != "push" || info.RefType != "branch" {
		t.Fatalf("unexpected principal %+v %+v", p, info)
	}

	other, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	pubDER, err := x509.MarshalPKIXPublicKey(&f.key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	pubPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER})

	hdr, _ := json.Marshal(map[string]string{"alg": "none", "typ": "JWT", "kid": "k1"})
	body, _ := json.Marshal(f.claims())
	noneTok := b64(hdr) + "." + b64(body) + "."

	expired := f.claims()
	expired.Expiry = jwt.NewNumericDate(time.Now().Add(-time.Hour))
	wrongAud := f.claims()
	wrongAud.Audience = jwt.Audience{"other"}
	noAud := f.claims()
	noAud.Audience = nil
	wrongIss := f.claims()
	wrongIss.Issuer = "https://evil.example"
	notYet := f.claims()
	notYet.NotBefore = jwt.NewNumericDate(time.Now().Add(time.Hour))
	noExp := f.claims()
	noExp.Expiry = nil

	cases := map[string]string{
		"forged signature": signJWT(t, jose.RS256, other, "k1", f.claims()),
		"unknown kid":      signJWT(t, jose.RS256, f.key, "nope", f.claims()),
		"alg none":         noneTok,
		"hs256 confusion":  signJWT(t, jose.HS256, pubPEM, "k1", f.claims()),
		"expired":          signJWT(t, jose.RS256, f.key, "k1", expired),
		"wrong audience":   signJWT(t, jose.RS256, f.key, "k1", wrongAud),
		"missing audience": signJWT(t, jose.RS256, f.key, "k1", noAud),
		"wrong issuer":     signJWT(t, jose.RS256, f.key, "k1", wrongIss),
		"not yet valid":    signJWT(t, jose.RS256, f.key, "k1", notYet),
		"missing exp":      signJWT(t, jose.RS256, f.key, "k1", noExp),
		"garbage":          "not.a.jwt",
	}
	for name, tok := range cases {
		t.Run(name, func(t *testing.T) {
			if _, _, err := f.v.Verify(ctx, tok); err == nil {
				t.Fatal("token accepted")
			}
		})
	}
}

func TestTokens(t *testing.T) {
	ctx := t.Context()
	store := NewMemTokenStore()
	tok, err := GenerateToken()
	if err != nil {
		t.Fatal(err)
	}
	if len(tok) < len(TokenPrefix)+43 || tok[:4] != TokenPrefix {
		t.Fatalf("bad token %q", tok)
	}
	h := HashToken(tok)
	if err := store.Put(ctx, TokenRecord{Hash: h, Principal: core.Principal{Subject: "token:ci", Groups: []string{"client"}}}); err != nil {
		t.Fatal(err)
	}
	p, err := VerifyToken(ctx, store, tok)
	if err != nil || p.Kind != core.PrincipalToken || p.Subject != "token:ci" {
		t.Fatalf("got %+v %v", p, err)
	}
	other, _ := GenerateToken()
	if _, err := VerifyToken(ctx, store, other); err == nil {
		t.Fatal("unknown token accepted")
	}
	if _, err := VerifyToken(ctx, store, "abc"); err == nil {
		t.Fatal("unprefixed token accepted")
	}
	if err := store.Delete(ctx, h); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyToken(ctx, store, tok); err == nil {
		t.Fatal("deleted token accepted")
	}
}

func TestMiddleware(t *testing.T) {
	f := newFixture(t)
	store := NewMemTokenStore()
	tok, _ := GenerateToken()
	_ = store.Put(t.Context(), TokenRecord{Hash: HashToken(tok), Principal: core.Principal{Subject: "token:a", Groups: []string{"reader"}}})
	sm, err := NewSessionManager(NewMemorySessionStore(), make([]byte, 32), time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	a := &Authenticator{JWT: f.v, Tokens: store, Sessions: sm}

	var gotSubject string
	var gotPipeline bool
	h := a.Middleware(RequireRole("pipeline", "admin")(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p, _ := PrincipalFrom(r.Context())
		_, gotPipeline = PipelineFrom(r.Context())
		gotSubject = p.Subject
		w.WriteHeader(http.StatusOK)
	})))

	do := func(mutate func(*http.Request)) int {
		r := httptest.NewRequest(http.MethodGet, "/", nil)
		mutate(r)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Code
	}

	if c := do(func(*http.Request) {}); c != http.StatusUnauthorized {
		t.Fatalf("no credentials: %d", c)
	}
	if c := do(func(r *http.Request) { r.Header.Set("Authorization", "Bearer garbage") }); c != http.StatusUnauthorized {
		t.Fatalf("garbage jwt: %d", c)
	}
	if c := do(func(r *http.Request) { r.Header.Set("Authorization", "Bearer ylk_nope") }); c != http.StatusUnauthorized {
		t.Fatalf("bad token: %d", c)
	}
	if c := do(func(r *http.Request) { r.Header.Set("Authorization", "Basic abc") }); c != http.StatusUnauthorized {
		t.Fatalf("basic: %d", c)
	}
	if c := do(func(r *http.Request) { r.Header.Set("Authorization", "Bearer "+tok) }); c != http.StatusForbidden {
		t.Fatalf("wrong role: %d", c)
	}
	jwtTok := signJWT(t, jose.RS256, f.key, "k1", f.claims())
	if c := do(func(r *http.Request) { r.Header.Set("Authorization", "Bearer "+jwtTok) }); c != http.StatusOK {
		t.Fatalf("valid jwt: %d", c)
	}
	if gotSubject != "gitlab:project/7" || !gotPipeline {
		t.Fatalf("principal not in context: %q %v", gotSubject, gotPipeline)
	}

	sess, err := sm.Issue(t.Context(), core.Principal{Subject: "oidc:alice", Groups: []string{"admin"}}, "", "")
	if err != nil {
		t.Fatal(err)
	}
	if c := do(func(r *http.Request) { r.AddCookie(&http.Cookie{Name: SessionCookie, Value: sess}) }); c != http.StatusOK {
		t.Fatalf("session: %d", c)
	}
	if gotSubject != "oidc:alice" {
		t.Fatalf("session principal %q", gotSubject)
	}
	if c := do(func(r *http.Request) { r.AddCookie(&http.Cookie{Name: SessionCookie, Value: sess + "x"}) }); c != http.StatusUnauthorized {
		t.Fatalf("tampered session: %d", c)
	}
}

func TestSessionExpiry(t *testing.T) {
	sm, _ := NewSessionManager(NewMemorySessionStore(), make([]byte, 32), time.Minute)
	v, _ := sm.Issue(t.Context(), core.Principal{Subject: "x"}, "", "")
	sm.Now = func() time.Time { return time.Now().Add(2 * time.Minute) }
	if _, err := sm.Resolve(t.Context(), v); err == nil {
		t.Fatal("expired session accepted")
	}
	if _, err := NewSessionManager(NewMemorySessionStore(), []byte("short"), time.Minute); err == nil {
		t.Fatal("short key accepted")
	}
}
