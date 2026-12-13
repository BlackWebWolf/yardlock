package oci

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/BlackWebWolf/yardlock/internal/core"
)

type noFeeds struct{ core.Catalog }

func (noFeeds) GetFeed(context.Context, string) (core.Feed, error) {
	return core.Feed{}, core.ErrNotFound
}

type fakeVerifier struct{}

func (fakeVerifier) Authenticate(r *http.Request) (core.Principal, error) {
	if r.Header.Get("Authorization") == "Bearer ylk_good" {
		return core.Principal{Subject: "token:ci"}, nil
	}
	return core.Principal{}, errors.New("bad")
}

type authEnv struct {
	h   http.Handler
	now time.Time
}

func newAuthEnv(anon bool) *authEnv {
	e := &authEnv{now: time.Unix(1_800_000_000, 0)}
	a := New(core.AdapterDeps{Catalog: noFeeds{}, Now: func() time.Time { return e.now }}, nil,
		WithAuth(AuthConfig{Verifier: fakeVerifier{}, Key: []byte(strings.Repeat("k", 32)), BaseURL: "https://reg.example", AllowAnonymous: anon}))
	mux := http.NewServeMux()
	a.Mount(mux)
	e.h = mux
	return e
}

func (e *authEnv) do(path, user, pass, bearer string) *httptest.ResponseRecorder {
	req := httptest.NewRequest("GET", path, nil)
	if pass != "" {
		req.SetBasicAuth(user, pass)
	}
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	w := httptest.NewRecorder()
	e.h.ServeHTTP(w, req)
	return w
}

func (e *authEnv) token(t *testing.T, scope string) string {
	t.Helper()
	w := e.do("/v2/token?service=yardlock&scope="+url.QueryEscape(scope), "any", "ylk_good", "")
	if w.Code != 200 {
		t.Fatalf("token = %d %s", w.Code, w.Body)
	}
	var b struct {
		Token       string `json:"token"`
		AccessToken string `json:"access_token"`
		ExpiresIn   int    `json:"expires_in"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &b); err != nil || b.Token == "" || b.Token != b.AccessToken || b.ExpiresIn != 300 {
		t.Fatalf("token body = %s", w.Body)
	}
	return b.Token
}

func TestChallenge(t *testing.T) {
	e := newAuthEnv(false)
	cases := map[string]string{
		"/v2/":                                `Bearer realm="https://reg.example/v2/token",service="yardlock"`,
		"/v2/prod/library/alpine/manifests/1": `Bearer realm="https://reg.example/v2/token",service="yardlock",scope="repository:prod/library/alpine:pull"`,
		"/v2/_catalog":                        `Bearer realm="https://reg.example/v2/token",service="yardlock",scope="registry:catalog:*"`,
	}
	for path, want := range cases {
		w := e.do(path, "", "", "")
		if w.Code != 401 || w.Header().Get("WWW-Authenticate") != want {
			t.Errorf("%s = %d %q", path, w.Code, w.Header().Get("WWW-Authenticate"))
		}
	}
}

func TestCredentialLessPullNamesTheConvention(t *testing.T) {
	e := newAuthEnv(false)
	message := func(w *httptest.ResponseRecorder) string {
		var b struct {
			Errors []struct{ Code, Message string } `json:"errors"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &b); err != nil || len(b.Errors) != 1 || b.Errors[0].Code != "UNAUTHORIZED" {
			t.Fatalf("body = %s", w.Body)
		}
		return b.Errors[0].Message
	}
	w := e.do("/v2/library/nginx/manifests/latest", "", "", "")
	want := `Bearer realm="https://reg.example/v2/token",service="yardlock",scope="repository:library/nginx:pull"`
	if w.Code != 401 || w.Header().Get("WWW-Authenticate") != want {
		t.Fatalf("challenge = %d %q", w.Code, w.Header().Get("WWW-Authenticate"))
	}
	for _, s := range []string{`"library/nginx"`, "reg.example/<feed>/<repository>", "docker login reg.example", "imagePullSecret"} {
		if !strings.Contains(message(w), s) {
			t.Errorf("challenge message %q lacks %q", message(w), s)
		}
	}
	w = e.do("/v2/token?service=yardlock&scope="+url.QueryEscape("repository:library/nginx:pull"), "", "", "")
	if w.Code != 401 || !strings.HasPrefix(w.Header().Get("WWW-Authenticate"), "Basic") ||
		!strings.Contains(message(w), "anonymous pull is disabled") || !strings.Contains(message(w), "reg.example/<feed>/<repository>") {
		t.Fatalf("anonymous token = %d %s", w.Code, w.Body)
	}
	if w := e.do("/v2/token", "u", "ylk_bad", ""); message(w) != "invalid credentials" {
		t.Fatalf("wrong secret message = %q", message(w))
	}
	if w := e.do("/v2/", "", "", ""); message(w) != "authentication required" {
		t.Fatalf("ping message = %q", message(w))
	}
}

func TestTokenFlow(t *testing.T) {
	e := newAuthEnv(false)
	tok := e.token(t, "repository:prod/library/alpine:pull")
	if w := e.do("/v2/", "", "", tok); w.Code != 200 {
		t.Fatalf("version check = %d", w.Code)
	}
	if w := e.do("/v2/prod/library/alpine/manifests/1", "", "", tok); w.Code != 404 || !strings.Contains(w.Body.String(), "unknown feed") {
		t.Fatalf("scoped resource = %d %s", w.Code, w.Body)
	}
	if w := e.do("/v2/prod/library/other/manifests/1", "", "", tok); w.Code != 401 || !strings.Contains(w.Header().Get("WWW-Authenticate"), `error="insufficient_scope"`) {
		t.Fatalf("other repo = %d %q", w.Code, w.Header().Get("WWW-Authenticate"))
	}
	if w := e.do("/v2/_catalog", "", "", tok); w.Code != 401 {
		t.Fatalf("catalog without scope = %d", w.Code)
	}
	if w := e.do("/v2/token", "u", "ylk_bad", ""); w.Code != 401 || !strings.HasPrefix(w.Header().Get("WWW-Authenticate"), "Basic") {
		t.Fatalf("wrong secret = %d", w.Code)
	}
	if w := e.do("/v2/token", "", "", ""); w.Code != 401 {
		t.Fatalf("no credentials = %d", w.Code)
	}
	if w := e.do("/v2/", "", "", tok+"x"); w.Code != 401 {
		t.Fatalf("tampered = %d", w.Code)
	}
	if w := e.do("/v2/", "", "", "ylk_good"); w.Code != 401 {
		t.Fatalf("raw secret as bearer = %d", w.Code)
	}
}

func TestTokenExpiry(t *testing.T) {
	e := newAuthEnv(false)
	tok := e.token(t, "repository:prod/a:pull")
	e.now = e.now.Add(299 * time.Second)
	if w := e.do("/v2/", "", "", tok); w.Code != 200 {
		t.Fatalf("before expiry = %d", w.Code)
	}
	e.now = e.now.Add(2 * time.Second)
	if w := e.do("/v2/", "", "", tok); w.Code != 401 || !strings.Contains(w.Header().Get("WWW-Authenticate"), `error="invalid_token"`) {
		t.Fatalf("expired = %d %q", w.Code, w.Header().Get("WWW-Authenticate"))
	}
}

func TestTokenPushDenied(t *testing.T) {
	e := newAuthEnv(false)
	for _, sc := range []string{"repository:prod/a:push", "repository:prod/a:pull,push", "repository:prod/a:*"} {
		w := e.do("/v2/token?scope="+url.QueryEscape(sc), "u", "ylk_good", "")
		if w.Code != 403 || !strings.Contains(w.Body.String(), "DENIED") {
			t.Errorf("%s = %d %s", sc, w.Code, w.Body)
		}
	}
}

func TestAnonymous(t *testing.T) {
	e := newAuthEnv(true)
	if w := e.do("/v2/", "", "", ""); w.Code != 200 {
		t.Fatalf("anonymous version check = %d", w.Code)
	}
	if w := e.do("/v2/token?scope=repository:prod/a:pull", "", "", ""); w.Code != 200 {
		t.Fatalf("anonymous token = %d", w.Code)
	}
	if w := e.do("/v2/token", "u", "ylk_bad", ""); w.Code != 401 {
		t.Fatalf("bad credentials = %d", w.Code)
	}
}
