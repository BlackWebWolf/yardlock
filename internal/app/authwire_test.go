package app

import (
	"bytes"
	"encoding/base64"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/BlackWebWolf/yardlock/internal/auth"
	"github.com/BlackWebWolf/yardlock/internal/config"
	"github.com/BlackWebWolf/yardlock/internal/server"
)

func TestBuildAuthMinimalConfigServesAnonymous401(t *testing.T) {
	cfg, err := config.Load(func(string) string { return "" })
	if err != nil {
		t.Fatal(err)
	}
	rt, err := buildAuth(t.Context(), cfg, slog.Default(), authDeps{tokens: auth.NewMemTokenStore()})
	if err != nil {
		t.Fatal(err)
	}
	h := server.New(server.Options{Auth: rt}).Handler()
	for path, want := range map[string]int{"/api/v1/me": http.StatusUnauthorized, "/healthz": http.StatusOK, "/auth/login": http.StatusNotFound} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, nil))
		if w.Code != want {
			t.Errorf("%s: %d, want %d", path, w.Code, want)
		}
	}
}

func TestBuildAuthCIJWT(t *testing.T) {
	env := map[string]string{
		"YARDLOCK_CI_JWT_ISSUER": "https://gl.example", "YARDLOCK_CI_JWT_AUDIENCE": "a", "YARDLOCK_CI_JWT_NAMESPACES": "g",
	}
	cfg, err := config.Load(func(k string) string { return env[k] })
	if err != nil {
		t.Fatal(err)
	}
	rt, err := buildAuth(t.Context(), cfg, slog.Default(), authDeps{tokens: auth.NewMemTokenStore()})
	if err != nil || rt.Auth.JWT == nil {
		t.Fatalf("jwt verifier not built: %v", err)
	}
}

func TestBuildAuthGitHubOIDC(t *testing.T) {
	env := map[string]string{
		"YARDLOCK_GITHUB_OIDC_AUDIENCE": "yardlock", "YARDLOCK_GITHUB_OIDC_REPOSITORIES": "acme:65,other/app",
		"YARDLOCK_GITHUB_OIDC_PROTECTED_REFS": "refs/heads/main", "YARDLOCK_GITHUB_OIDC_ACTOR_EMAILS": "Octocat=octo@example.com",
	}
	cfg, err := config.Load(func(k string) string { return env[k] })
	if err != nil {
		t.Fatal(err)
	}
	rt, err := buildAuth(t.Context(), cfg, slog.Default(), authDeps{tokens: auth.NewMemTokenStore()})
	if err != nil || rt.Auth.GitHub == nil || rt.Auth.JWT != nil || rt.Auth.GitHub.Issuer() != auth.GitHubIssuer {
		t.Fatalf("github verifier not built: %v", err)
	}
	env["YARDLOCK_GITHUB_OIDC_PROTECTED_REFS"] = "main"
	cfg, err = config.Load(func(k string) string { return env[k] })
	if err != nil {
		t.Fatal(err)
	}
	if _, err := buildAuth(t.Context(), cfg, slog.Default(), authDeps{tokens: auth.NewMemTokenStore()}); err == nil {
		t.Fatal("short protected ref accepted")
	}
}

func TestBuildAuthWarnsSkippedProvider(t *testing.T) {
	var buf bytes.Buffer
	cfg := config.Config{SkippedAuthProviders: []config.SkippedAuthProvider{{
		Provider: config.AuthProvider{ID: "google"}, SecretFile: "/run/google-secret", Reason: "client_secret_file does not exist",
	}}}
	rt, err := buildAuth(t.Context(), cfg, slog.New(slog.NewTextHandler(&buf, nil)), authDeps{tokens: auth.NewMemTokenStore()})
	if err != nil || len(rt.Logins) != 0 {
		t.Fatalf("%v %+v", err, rt.Logins)
	}
	if out := buf.String(); !strings.Contains(out, "level=WARN") || !strings.Contains(out, "provider=google") || !strings.Contains(out, "/run/google-secret") {
		t.Fatalf("log %q", out)
	}
}

func TestBuildAuthPersonalTokens(t *testing.T) {
	env := map[string]string{
		"YARDLOCK_SESSION_KEY": base64.StdEncoding.EncodeToString([]byte(strings.Repeat("0123456789abcdef", 2))), "YARDLOCK_API_TOKEN_MAX_TTL": "720h",
		"YARDLOCK_API_TOKEN_MAX_ACTIVE": "5",
	}
	cfg, err := config.Load(func(k string) string { return env[k] })
	if err != nil {
		t.Fatal(err)
	}
	store := &auth.MemPersonalTokenStore{}
	rt, err := buildAuth(t.Context(), cfg, slog.Default(), authDeps{tokens: auth.NewMemTokenStore(), sessions: auth.NewMemorySessionStore(), personal: store})
	if err != nil {
		t.Fatal(err)
	}
	if rt.Tokens == nil || rt.Auth.Personal != rt.Tokens || rt.Tokens.MaxTTL != 720*time.Hour || rt.Tokens.MaxActive != 5 || rt.Tokens.DefaultTTL() != 720*time.Hour {
		t.Fatalf("personal tokens not wired: %+v", rt.Tokens)
	}
	if _, ok := rt.Tokens.Providers("default"); ok {
		t.Fatal("unconfigured provider resolves")
	}
	env["YARDLOCK_API_TOKEN_MAX_TTL"] = "1h"
	if _, err := config.Load(func(k string) string { return env[k] }); err == nil {
		t.Fatal("max ttl under a day accepted")
	}
}
