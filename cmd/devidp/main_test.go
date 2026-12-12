//go:build devidp

package main

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestMountUnderBasePath(t *testing.T) {
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte(r.URL.Path)) })
	for _, tc := range []struct{ base, path, want string }{
		{"", "/authorize", "/authorize"},
		{"/idp", "/idp/authorize", "/authorize"},
		{"/idp/", "/idp/.well-known/openid-configuration", "/.well-known/openid-configuration"},
		{"/idp", "/healthz", "/healthz"},
	} {
		rec := httptest.NewRecorder()
		mount(h, tc.base).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, tc.path, nil))
		if rec.Code != http.StatusOK || rec.Body.String() != tc.want {
			t.Errorf("base %q %s: %d %q, want %q", tc.base, tc.path, rec.Code, rec.Body.String(), tc.want)
		}
	}
	rec := httptest.NewRecorder()
	mount(h, "/idp").ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/authorize", nil))
	if rec.Code != http.StatusNotFound {
		t.Errorf("outside base path: %d", rec.Code)
	}
}
