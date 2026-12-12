package oci

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/BlackWebWolf/yardlock/internal/core"
)

type knownFeeds struct {
	core.Catalog
	names []string
}

func (k knownFeeds) GetFeed(_ context.Context, name string) (core.Feed, error) {
	for _, n := range k.names {
		if n == name {
			return core.Feed{Name: n}, nil
		}
	}
	return core.Feed{}, core.ErrNotFound
}

func TestResolveFeed(t *testing.T) {
	cat := knownFeeds{names: []string{"prod", "sandbox"}}
	for _, tc := range []struct {
		def, path, feed, name string
	}{
		{"", "/v2/prod/library/alpine/manifests/3", "prod", "library/alpine"},
		{"", "/v2/library/alpine/manifests/3", "library", ""},
		{"prod", "/v2/library/alpine/manifests/3", "prod", "library/alpine"},
		{"prod", "/v2/sandbox/alpine/blobs/sha256:00", "sandbox", "alpine"},
		{"prod", "/v2/alpine/tags/list", "prod", "alpine"},
		{"prod", "/v2/ghcr.io/org/app/manifests/v1", "prod", "ghcr.io/org/app"},
		{"prod", "/v2/token", "", ""},
		{"prod", "/v2/", "", ""},
		{"prod", "/v2/library/alpine/uploads/x", "", ""},
	} {
		a := New(core.AdapterDeps{Catalog: cat}, nil, WithDefaultFeed(tc.def))
		r := httptest.NewRequest(http.MethodGet, tc.path, nil)
		if got := a.FeedOf(r); got != tc.feed {
			t.Errorf("default %q, FeedOf(%s) = %q, want %q", tc.def, tc.path, got, tc.feed)
		}
		if tc.name == "" {
			continue
		}
		full, _, _, _ := repoPath(strings.TrimPrefix(tc.path, "/v2/"))
		f, name, err := a.resolveFeed(r.Context(), full)
		if err != nil || f.Name != tc.feed || name != tc.name {
			t.Errorf("default %q, resolveFeed(%s) = %q %q %v", tc.def, full, f.Name, name, err)
		}
	}
}

func TestNoDefaultFeedUnchanged(t *testing.T) {
	a := New(core.AdapterDeps{Catalog: knownFeeds{names: []string{"prod"}}}, nil)
	for path, code := range map[string]int{
		"/v2/library/alpine/manifests/3": http.StatusNotFound,
		"/v2/alpine/manifests/3":         http.StatusBadRequest,
	} {
		w := httptest.NewRecorder()
		a.serve(w, httptest.NewRequest(http.MethodGet, path, nil))
		if w.Code != code {
			t.Errorf("%s = %d %s, want %d", path, w.Code, w.Body, code)
		}
	}
}
