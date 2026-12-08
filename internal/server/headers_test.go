package server

import (
	"io"
	"log/slog"
	"net/http"
	"testing"
)

// The approval UI must not be frameable by another site (clickjacking of approve/promote/revoke).
func TestSecurityHeadersOnEveryResponse(t *testing.T) {
	s := New(Options{
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil)), Addr: "127.0.0.1:0", MetricsAddr: "127.0.0.1:0",
		NotFound: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("<html>")) }),
	})
	for _, path := range []string{"/healthz", "/requests/42", "/does-not-exist"} {
		rec := get(s.Handler(), path)
		want := map[string]string{
			"X-Frame-Options":         "DENY",
			"Content-Security-Policy": "frame-ancestors 'none'",
			"X-Content-Type-Options":  "nosniff",
		}
		for k, v := range want {
			if got := rec.Header().Get(k); got != v {
				t.Errorf("%s: %s = %q, want %q", path, k, got, v)
			}
		}
	}
}
