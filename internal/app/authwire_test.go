package app

import (
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"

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
