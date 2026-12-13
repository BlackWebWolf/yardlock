package auth

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"

	"github.com/BlackWebWolf/yardlock/internal/core"
)

type ghFixture struct {
	key     *ecdsa.PrivateKey
	issuer  string
	v       *GitHubVerifier
	fetches *atomic.Int32
}

func newGHFixture(t *testing.T, mutate func(*GitHubConfig)) *ghFixture {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var fetches atomic.Int32
	set := jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &key.PublicKey, KeyID: "gh1", Algorithm: "ES256", Use: "sig"}}}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/.well-known/jwks" {
			http.NotFound(w, r)
			return
		}
		fetches.Add(1)
		_ = json.NewEncoder(w).Encode(set)
	}))
	t.Cleanup(srv.Close)
	cfg := GitHubConfig{
		Issuer: srv.URL, Audience: testAud, Repositories: []string{"acme:65", "Other/App"},
		ProtectedRefs: []string{"refs/heads/main", "refs/tags/v*"}, ProtectedEnvironments: []string{"prod"},
		ActorEmails: map[string]string{"OctoCat": "octo@example.com"}, Groups: []string{"ci"},
	}
	if mutate != nil {
		mutate(&cfg)
	}
	v, err := NewGitHubVerifier(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return &ghFixture{key: key, issuer: srv.URL, v: v, fetches: &fetches}
}

func (f *ghFixture) claims() map[string]any {
	now := time.Now()
	return map[string]any{
		"iss": f.issuer, "aud": testAud, "sub": "repo:acme/app:ref:refs/heads/main",
		"exp": now.Add(5 * time.Minute).Unix(), "nbf": now.Add(-time.Minute).Unix(), "iat": now.Unix(),
		"repository": "acme/app", "repository_id": "74", "repository_owner": "acme", "repository_owner_id": "65",
		"actor": "octocat", "actor_id": "12", "ref": "refs/heads/main", "ref_type": "branch", "event_name": "push",
		"workflow_ref": "acme/app/.github/workflows/ci.yml@refs/heads/main", "run_id": "99",
	}
}

func (f *ghFixture) sign(t *testing.T, key any, c map[string]any) string {
	t.Helper()
	s, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: key}, (&jose.SignerOptions{}).WithType("JWT").WithHeader("kid", "gh1"))
	if err != nil {
		t.Fatal(err)
	}
	raw, err := jwt.Signed(s).Claims(c).Serialize()
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func with(c map[string]any, kv ...any) map[string]any {
	out := maps.Clone(c)
	for i := 0; i < len(kv); i += 2 {
		if kv[i+1] == nil {
			delete(out, kv[i].(string))
		} else {
			out[kv[i].(string)] = kv[i+1]
		}
	}
	return out
}

func TestGitHubVerify(t *testing.T) {
	f := newGHFixture(t, nil)
	p, info, err := f.v.Verify(t.Context(), f.sign(t, f.key, f.claims()))
	if err != nil {
		t.Fatalf("valid token rejected: %v", err)
	}
	if p.Kind != core.PrincipalPipeline || p.Subject != "github:repo/74" || p.Display != "acme/app" || !slices.Equal(p.Groups, []string{"ci"}) {
		t.Fatalf("principal %+v", p)
	}
	want := PipelineInfo{ProjectID: "74", ProjectPath: "acme/app", PipelineID: "99", PipelineSource: "push", Ref: "refs/heads/main",
		RefType: "branch", RefProtected: true, UserLogin: "octocat", UserEmail: "octo@example.com",
		WorkflowRef:      "acme/app/.github/workflows/ci.yml@refs/heads/main",
		OriginRequesters: []string{"email:octo@example.com", "github:octocat"}}
	if info.ProjectID != want.ProjectID || info.ProjectPath != want.ProjectPath || info.PipelineID != want.PipelineID ||
		info.PipelineSource != want.PipelineSource || info.Ref != want.Ref || info.RefType != want.RefType || !info.RefProtected ||
		info.UserLogin != want.UserLogin || info.UserEmail != want.UserEmail || info.WorkflowRef != want.WorkflowRef ||
		!slices.Equal(info.OriginRequesters, want.OriginRequesters) {
		t.Fatalf("info %+v", info)
	}

	_, info, err = f.v.Verify(t.Context(), f.sign(t, f.key, with(f.claims(), "actor", "someone")))
	if err != nil || info.UserEmail != "" || !slices.Equal(info.OriginRequesters, []string{"github:someone"}) {
		t.Fatalf("unmapped actor: %v %+v", err, info)
	}
	_, info, err = f.v.Verify(t.Context(), f.sign(t, f.key, with(f.claims(), "repository", "other/app", "repository_owner", "other",
		"repository_id", "1", "repository_owner_id", "2")))
	if err != nil || info.ProjectPath != "other/app" {
		t.Fatalf("allowed repository: %v %+v", err, info)
	}
	if f.fetches.Load() != 1 {
		t.Fatalf("jwks fetched %d times, want 1 (cached)", f.fetches.Load())
	}
}

func TestGitHubVerifyRejects(t *testing.T) {
	f := newGHFixture(t, nil)
	other, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	c := f.claims()
	cases := map[string]string{
		"forged signature":     f.sign(t, other, c),
		"wrong issuer":         f.sign(t, f.key, with(c, "iss", "https://token.actions.githubusercontent.com")),
		"wrong audience":       f.sign(t, f.key, with(c, "aud", "https://github.com/acme")),
		"missing audience":     f.sign(t, f.key, with(c, "aud", nil)),
		"expired":              f.sign(t, f.key, with(c, "exp", time.Now().Add(-time.Hour).Unix())),
		"missing exp":          f.sign(t, f.key, with(c, "exp", nil)),
		"not yet valid":        f.sign(t, f.key, with(c, "nbf", time.Now().Add(time.Hour).Unix())),
		"other owner":          f.sign(t, f.key, with(c, "repository", "evil/app", "repository_owner", "evil")),
		"other repo of owner":  f.sign(t, f.key, with(c, "repository", "other/tool", "repository_owner", "other")),
		"owner id mismatch":    f.sign(t, f.key, with(c, "repository_owner_id", "666")),
		"owner claim mismatch": f.sign(t, f.key, with(c, "repository_owner", "other")),
		"repository prefix":    f.sign(t, f.key, with(c, "repository", "acme-evil/app", "repository_owner", "acme-evil")),
		"missing repo id":      f.sign(t, f.key, with(c, "repository_id", nil)),
		"missing owner id":     f.sign(t, f.key, with(c, "repository_owner_id", nil)),
		"missing subject":      f.sign(t, f.key, with(c, "sub", nil)),
		"garbage":              "not.a.jwt",
	}
	for name, tok := range cases {
		t.Run(name, func(t *testing.T) {
			if _, _, err := f.v.Verify(t.Context(), tok); err == nil {
				t.Fatal("token accepted")
			}
		})
	}

	pinned := newGHFixture(t, func(c *GitHubConfig) { c.Repositories = []string{"acme/app:75"} })
	if _, _, err := pinned.v.Verify(t.Context(), pinned.sign(t, pinned.key, pinned.claims())); err == nil {
		t.Fatal("repository id pin ignored")
	}
}

func TestGitHubProtectedRef(t *testing.T) {
	f := newGHFixture(t, nil)
	for name, tc := range map[string]struct {
		kv   []any
		want bool
	}{
		"protected branch":               {nil, true},
		"tag prefix":                     {[]any{"ref", "refs/tags/v1.2.0", "ref_type", "tag"}, true},
		"feature branch":                 {[]any{"ref", "refs/heads/feature"}, false},
		"branch named like a prefix":     {[]any{"ref", "refs/heads/main-x"}, false},
		"pull request merge ref":         {[]any{"ref", "refs/pull/1/merge", "event_name", "pull_request"}, false},
		"pull_request_target on main":    {[]any{"event_name", "pull_request_target"}, false},
		"workflow_run on main":           {[]any{"event_name", "workflow_run"}, false},
		"missing ref":                    {[]any{"ref", nil}, false},
		"ref_protected claim is ignored": {[]any{"ref", "refs/heads/feature", "ref_protected", "true"}, false},
		"protected environment":          {[]any{"ref", "refs/heads/feature", "environment", "Prod"}, true},
		"other environment":              {[]any{"ref", "refs/heads/feature", "environment", "staging"}, false},
	} {
		t.Run(name, func(t *testing.T) {
			_, info, err := f.v.Verify(t.Context(), f.sign(t, f.key, with(f.claims(), tc.kv...)))
			if err != nil || info.RefProtected != tc.want {
				t.Fatalf("err %v protected %v, want %v", err, info.RefProtected, tc.want)
			}
		})
	}

	none := newGHFixture(t, func(c *GitHubConfig) { c.ProtectedRefs, c.ProtectedEnvironments = nil, nil })
	if _, info, err := none.v.Verify(t.Context(), none.sign(t, none.key, none.claims())); err != nil || info.RefProtected {
		t.Fatalf("nothing configured: %v %v", err, info.RefProtected)
	}
}

func TestNewGitHubVerifierConfig(t *testing.T) {
	base := GitHubConfig{Audience: "a", Repositories: []string{"acme"}}
	v, err := NewGitHubVerifier(base)
	if err != nil || v.Issuer() != GitHubIssuer || v.jwks.url != GitHubIssuer+"/.well-known/jwks" {
		t.Fatalf("defaults: %v", err)
	}
	for name, mutate := range map[string]func(*GitHubConfig){
		"no audience":       func(c *GitHubConfig) { c.Audience = "" },
		"no repositories":   func(c *GitHubConfig) { c.Repositories = nil },
		"http issuer":       func(c *GitHubConfig) { c.Issuer = "http://token.example" },
		"empty owner":       func(c *GitHubConfig) { c.Repositories = []string{"/app"} },
		"nested repo":       func(c *GitHubConfig) { c.Repositories = []string{"acme/app/x"} },
		"bad id":            func(c *GitHubConfig) { c.Repositories = []string{"acme:x"} },
		"short ref":         func(c *GitHubConfig) { c.ProtectedRefs = []string{"main"} },
		"inner wildcard":    func(c *GitHubConfig) { c.ProtectedRefs = []string{"refs/*/main"} },
		"bad actor mapping": func(c *GitHubConfig) { c.ActorEmails = map[string]string{"octocat": "nope"} },
	} {
		t.Run(name, func(t *testing.T) {
			c := base
			mutate(&c)
			if _, err := NewGitHubVerifier(c); err == nil {
				t.Fatal("accepted")
			}
		})
	}
}

// Both verifiers behind one Authenticator: the token's issuer picks the verifier, and a GitHub token is refused
// when GitHub Actions auth is off.
func TestMiddlewareRoutesGitHub(t *testing.T) {
	gl, gh := newFixture(t), newGHFixture(t, nil)
	var got core.Principal
	var info PipelineInfo
	serve := func(a *Authenticator, tok string) int {
		h := a.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			got, _ = PrincipalFrom(r.Context())
			info, _ = PipelineFrom(r.Context())
		}))
		r := httptest.NewRequest(http.MethodGet, "/", nil)
		r.Header.Set("Authorization", "Bearer "+tok)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Code
	}
	both := &Authenticator{JWT: gl.v, GitHub: gh.v}
	if c := serve(both, gh.sign(t, gh.key, gh.claims())); c != http.StatusOK || got.Subject != "github:repo/74" || !info.RefProtected {
		t.Fatalf("github token: %d %+v", c, got)
	}
	if c := serve(both, signJWT(t, jose.RS256, gl.key, "k1", gl.claims())); c != http.StatusOK || got.Subject != "gitlab:project/7" {
		t.Fatalf("gitlab token: %d %+v", c, got)
	}
	if c := serve(&Authenticator{JWT: gl.v}, gh.sign(t, gh.key, gh.claims())); c != http.StatusUnauthorized {
		t.Fatalf("github token without github auth: %d", c)
	}
	if c := serve(&Authenticator{GitHub: gh.v}, signJWT(t, jose.RS256, gl.key, "k1", gl.claims())); c != http.StatusUnauthorized {
		t.Fatalf("gitlab token without gitlab auth: %d", c)
	}
}
