package api

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/getkin/kin-openapi/openapi3"
	"github.com/getkin/kin-openapi/openapi3filter"
	"github.com/getkin/kin-openapi/routers"
	"github.com/getkin/kin-openapi/routers/gorillamux"
	"github.com/go-chi/chi/v5"
	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"

	"github.com/BlackWebWolf/yardlock/internal/auth"
	"github.com/BlackWebWolf/yardlock/internal/core"
)

type env struct {
	t      *testing.T
	h      http.Handler
	sm     *auth.SessionManager
	tokens *auth.MemTokenStore
	key    *ecdsa.PrivateKey
	issuer string
	// ghIssuer is the GitHub Actions OIDC issuer; it shares key k1 with the GitLab one.
	ghIssuer string
	router   routers.Router
	doc      *openapi3.T
}

type caller func(e *env, r *http.Request)

func newEnv(t *testing.T, cat core.Catalog, hooks Hooks) *env {
	t.Helper()
	return newEnvWith(t, Options{Catalog: cat, Hooks: hooks})
}

func newEnvWith(t *testing.T, o Options) *env {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	noErr(t, err)
	jwks := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &key.PublicKey, KeyID: "k1", Algorithm: "ES256", Use: "sig"}}})
	}))
	t.Cleanup(jwks.Close)
	ghJWKS := httptest.NewServer(jwks.Config.Handler)
	t.Cleanup(ghJWKS.Close)
	gh, err := auth.NewGitHubVerifier(auth.GitHubConfig{Issuer: ghJWKS.URL, Audience: "yardlock", Repositories: []string{"acme"},
		ProtectedRefs: []string{"refs/heads/main"}, ActorEmails: map[string]string{"dev": "dev@example.com"}})
	noErr(t, err)
	ver, err := auth.NewJWTVerifier(auth.JWTConfig{Issuer: jwks.URL, Audience: "yardlock", Namespaces: []string{"acme"},
		Groups: []string{"prod-approvers", "staging-approvers"}})
	noErr(t, err)
	sm, err := auth.NewSessionManager(auth.NewMemorySessionStore(), bytes.Repeat([]byte("k"), 32), time.Hour)
	noErr(t, err)
	sm.Secure = false
	tokens := auth.NewMemTokenStore()
	a := &auth.Authenticator{JWT: ver, GitHub: gh, Tokens: tokens, Sessions: sm}

	r := chi.NewRouter()
	r.Use(JSONErrors, a.Middleware)
	if o.Now == nil {
		o.Now = func() time.Time { return t0 }
	}
	New(o).Mount(r)

	doc, err := openapi3.NewLoader().LoadFromData(specBytes(t))
	noErr(t, err)
	doc.Servers = openapi3.Servers{{URL: "/api/v1"}}
	router, err := gorillamux.NewRouter(doc)
	noErr(t, err)
	return &env{t: t, h: r, sm: sm, tokens: tokens, key: key, issuer: jwks.URL, ghIssuer: ghJWKS.URL, router: router, doc: doc}
}

func asUser(p core.Principal) caller {
	return func(e *env, r *http.Request) {
		p.Kind = core.PrincipalUser
		v, err := e.sm.Issue(context.Background(), p, "", "")
		noErr(e.t, err)
		r.AddCookie(&http.Cookie{Name: e.sm.CookieName(), Value: v})
		r.Header.Set("X-Yardlock-CSRF", "1")
	}
}

func asToken(p core.Principal) caller {
	return func(e *env, r *http.Request) {
		tok, err := auth.GenerateToken()
		noErr(e.t, err)
		noErr(e.t, e.tokens.Put(context.Background(), auth.TokenRecord{Hash: auth.HashToken(tok), Principal: p}))
		r.Header.Set("Authorization", "Bearer "+tok)
	}
}

func asPipeline(projectID string) caller {
	return func(e *env, r *http.Request) {
		sig, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: e.key},
			(&jose.SignerOptions{}).WithType("JWT").WithHeader("kid", "k1"))
		noErr(e.t, err)
		raw, err := jwt.Signed(sig).Claims(map[string]any{"iss": e.issuer, "sub": "job", "aud": "yardlock",
			"exp": time.Now().Add(time.Minute).Unix(), "project_id": projectID, "project_path": "acme/app"}).Serialize()
		noErr(e.t, err)
		r.Header.Set("Authorization", "Bearer "+raw)
	}
}

func specBytes(t testing.TB) []byte {
	t.Helper()
	b, err := os.ReadFile("../../api/openapi.yaml")
	noErr(t, err)
	return b
}

func noErr(t testing.TB, err error, msg ...any) {
	t.Helper()
	if err != nil {
		if len(msg) > 0 {
			t.Fatalf("%v: %s", err, fmt.Sprintf(msg[0].(string), msg[1:]...))
		}
		t.Fatal(err)
	}
}

type result struct {
	status int
	body   []byte
	header http.Header
}

func (r result) json(t *testing.T, v any) {
	t.Helper()
	noErr(t, json.Unmarshal(r.body, v), string(r.body))
}

// do sends the request through the router, validating request and response against api/openapi.yaml.
// invalidInput skips request validation for deliberately malformed requests.
func (e *env) do(who caller, method, path string, body any, invalidInput ...bool) result {
	e.t.Helper()
	var raw []byte
	if s, ok := body.(string); ok {
		raw = []byte(s)
	} else if body != nil {
		var err error
		raw, err = json.Marshal(body)
		noErr(e.t, err)
	}
	return e.send(who, method, path, "application/json", raw, invalidInput...)
}

// send is do with an explicit content type and raw body.
func (e *env) send(who caller, method, path, ctype string, raw []byte, invalidInput ...bool) result {
	e.t.Helper()
	mk := func() *http.Request {
		r := httptest.NewRequest(method, "/api/v1"+path, bytes.NewReader(raw))
		if raw != nil {
			r.Header.Set("Content-Type", ctype)
		}
		if who != nil {
			who(e, r)
		}
		return r
	}
	req := mk()
	opts := &openapi3filter.Options{AuthenticationFunc: openapi3filter.NoopAuthenticationFunc}
	vreq := mk()
	route, params, err := e.router.FindRoute(vreq)
	noErr(e.t, err, "route %s %s", method, path)
	in := &openapi3filter.RequestValidationInput{Request: vreq, PathParams: params, Route: route, Options: opts}
	if len(invalidInput) == 0 {
		noErr(e.t, openapi3filter.ValidateRequest(context.Background(), in), "request %s %s", method, path)
	}

	rec := httptest.NewRecorder()
	e.h.ServeHTTP(rec, req)
	res := rec.Result()
	out, err := io.ReadAll(res.Body)
	noErr(e.t, err)

	in.Request = mk()
	rin := &openapi3filter.ResponseValidationInput{RequestValidationInput: in, Status: res.StatusCode, Header: res.Header,
		Body: io.NopCloser(bytes.NewReader(out)), Options: &openapi3filter.Options{IncludeResponseStatus: true}}
	if strings.HasPrefix(res.Header.Get("Content-Type"), "application/x-ndjson") {
		rin.Options.ExcludeResponseBody = true
		e.validateNDJSON(out)
	}
	noErr(e.t, openapi3filter.ValidateResponse(context.Background(), rin), "response %s %s -> %d: %s", method, path, res.StatusCode, out)
	return result{res.StatusCode, out, res.Header}
}

func (e *env) validateNDJSON(body []byte) {
	e.t.Helper()
	schema := e.doc.Components.Schemas["AuditEvent"].Value
	for _, line := range bytes.Split(bytes.TrimSpace(body), []byte("\n")) {
		if len(line) == 0 {
			continue
		}
		var v any
		noErr(e.t, json.Unmarshal(line, &v), string(line))
		noErr(e.t, schema.VisitJSON(v), string(line))
	}
}
