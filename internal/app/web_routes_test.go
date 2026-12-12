package app

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"

	"github.com/BlackWebWolf/yardlock/internal/server"
)

func TestDeepLinksVersusRegistryRoutes(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, "index.html", "<!doctype html>INDEX")
	write(t, dir, "assets/a-1.js", "JS")
	ui, err := webHandler(dir)
	if err != nil {
		t.Fatal(err)
	}
	json := func(code int, body string) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(code)
			_, _ = w.Write([]byte(body))
		})
	}
	s := server.New(server.Options{
		Addr: "127.0.0.1:0", MetricsAddr: "127.0.0.1:0", NotFound: ui,
		Routes: func(r chi.Router) {
			r.Handle("/api/v1/me", json(200, `{"me":1}`))
			r.Group(func(r chi.Router) {
				r.Use(uiFirst(ui))
				r.Handle("/{feed}/npm/{package}", json(401, `{"npm":1}`))
				r.Handle("/{feed}/npm/{scope}/{name}", json(401, `{"npm":1}`))
				r.Handle("/{feed}/raw/*", json(404, `{"raw":1}`))
			})
			r.Handle("/v2/*", json(401, `{"oci":1}`))
		},
	})
	const html, js = "text/html", "application/json"
	for _, tc := range []struct {
		method, path string
		code         int
		typ, body    string
	}{
		{"GET", "/", 200, html, "INDEX"},
		{"GET", "/packages", 200, html, "INDEX"},
		{"GET", "/packages/oci/docker.io%2Flibrary%2Fnode", 200, html, "INDEX"},
		{"GET", "/packages/oci/docker.io/library/node", 200, html, "INDEX"},
		{"GET", "/packages/npm/lodash", 200, html, "INDEX"},
		{"GET", "/packages/npm/%40scope%2Fname", 200, html, "INDEX"},
		{"GET", "/packages/npm/@scope/name", 200, html, "INDEX"},
		{"GET", "/packages/raw/acme/tool", 200, html, "INDEX"},
		{"GET", "/requests", 200, html, "INDEX"},
		{"GET", "/requests/new", 200, html, "INDEX"},
		{"GET", "/requests/10", 200, html, "INDEX"},
		{"GET", "/approvals", 200, html, "INDEX"},
		{"GET", "/dashboards", 200, html, "INDEX"},
		{"GET", "/audit", 200, html, "INDEX"},
		{"GET", "/account", 200, html, "INDEX"},
		{"GET", "/admin/users", 200, html, "INDEX"},
		{"HEAD", "/admin/users", 200, html, ""},
		{"GET", "/assets/a-1.js", 200, "javascript", "JS"},
		{"GET", "/prod/npm/lodash", 401, js, `{"npm":1}`},
		{"GET", "/prod/npm/%40scope%2Fname", 401, js, `{"npm":1}`},
		{"GET", "/prod/npm/@scope/name", 401, js, `{"npm":1}`},
		{"GET", "/prod/raw/acme/tool/1.0.0", 404, js, `{"raw":1}`},
		{"GET", "/prod/npm/missing/-/x.tgz", 404, "text/plain", "404"},
		{"GET", "/v2/prod/library/alpine/manifests/latest", 401, js, `{"oci":1}`},
		{"GET", "/v2/", 401, js, `{"oci":1}`},
		{"GET", "/api/v1/me", 200, js, `{"me":1}`},
		{"GET", "/api/v1/nope", 404, "text/plain", "404"},
		{"GET", "/auth/nope", 404, "text/plain", "404"},
		{"GET", "/prod", 404, "text/plain", "404"},
		{"GET", "/nope/npm/x/y/z", 404, "text/plain", "404"},
		{"POST", "/requests/10", 404, "text/plain", "404"},
	} {
		rec := httptest.NewRecorder()
		req := httptest.NewRequestWithContext(t.Context(), tc.method, tc.path, nil)
		s.Handler().ServeHTTP(rec, req)
		if rec.Code != tc.code || !strings.Contains(rec.Header().Get("Content-Type"), tc.typ) || !strings.Contains(rec.Body.String(), tc.body) {
			t.Errorf("%s %s = %d %q %q, want %d %s %q", tc.method, tc.path, rec.Code, rec.Header().Get("Content-Type"), rec.Body.String(), tc.code, tc.typ, tc.body)
		}
		if tc.typ == html {
			for k, v := range map[string]string{"Cache-Control": "no-cache", "X-Frame-Options": "DENY", "Content-Security-Policy": "frame-ancestors 'none'", "X-Content-Type-Options": "nosniff"} {
				if got := rec.Header().Get(k); got != v {
					t.Errorf("%s %s: %s = %q, want %q", tc.method, tc.path, k, got, v)
				}
			}
		}
	}
}
