package app

import (
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/BlackWebWolf/yardlock/internal/auth"
	"github.com/BlackWebWolf/yardlock/internal/core"
)

func write(t *testing.T, dir, name, body string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestWebHandler(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, "index.html", "INDEX")
	write(t, dir, "assets/a-1.js", "JS")
	write(t, dir, "favicon.svg", "SVG")
	h, err := webHandler(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ path, body, cache string }{
		{"/", "INDEX", "no-cache"},
		{"/requests/42", "INDEX", "no-cache"},
		{"/assets/a-1.js", "JS", "immutable"},
		{"/favicon.svg", "SVG", "no-cache"},
		{"/api/v1/nope", "404", ""},
		{"/v2/x", "404", ""},
	} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, tc.path, nil))
		if !strings.Contains(w.Body.String(), tc.body) || !strings.Contains(w.Header().Get("Cache-Control"), tc.cache) {
			t.Errorf("%s: %d %q cache %q", tc.path, w.Code, w.Body.String(), w.Header().Get("Cache-Control"))
		}
	}
	if _, err := webHandler(t.TempDir()); err == nil {
		t.Fatal("missing index.html accepted")
	}
}

func TestLoadTokens(t *testing.T) {
	sum := sha256.Sum256([]byte("ylk_secret"))
	p := write(t, t.TempDir(), "t.json", `[{"sha256":"`+hex.EncodeToString(sum[:])+`","subject":"token:ci","groups":["approvers"]}]`)
	s, err := loadTokens(t.Context(), p)
	if err != nil {
		t.Fatal(err)
	}
	pr, err := auth.VerifyToken(t.Context(), s, "ylk_secret")
	if err != nil || pr.Subject != "token:ci" || pr.Kind != core.PrincipalToken || pr.Groups[0] != "approvers" {
		t.Fatalf("%+v %v", pr, err)
	}
	old := sha256.Sum256([]byte("ylk_old"))
	soon := sha256.Sum256([]byte("ylk_soon"))
	p = write(t, t.TempDir(), "t.json", `[{"sha256":"`+hex.EncodeToString(old[:])+`","subject":"token:old","expires_at":"2020-01-01T00:00:00Z"},
		{"sha256":"`+hex.EncodeToString(soon[:])+`","subject":"token:soon","expires_at":"2999-01-01T00:00:00Z"}]`)
	if s, err = loadTokens(t.Context(), p); err != nil {
		t.Fatal(err)
	}
	if _, err := auth.VerifyToken(t.Context(), s, "ylk_old"); err == nil {
		t.Fatal("expired token accepted")
	}
	if pr, err := auth.VerifyToken(t.Context(), s, "ylk_soon"); err != nil || pr.Subject != "token:soon" {
		t.Fatalf("unexpired token: %+v %v", pr, err)
	}
	bad := write(t, t.TempDir(), "t.json", `[{"sha256":"zz","subject":"x"}]`)
	if _, err := loadTokens(t.Context(), bad); err == nil {
		t.Fatal("bad hash accepted")
	}
}
