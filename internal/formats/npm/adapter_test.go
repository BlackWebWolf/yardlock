package npm_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/BlackWebWolf/yardlock/internal/core"
	"github.com/BlackWebWolf/yardlock/internal/formats/npm"
)

type stubCatalog struct {
	core.Catalog
	approved   map[string][]string // feed -> approved version names
	discovered []string
	pkgs       map[string]core.ID
	blocked    []core.BlockedRecord
}

func (c *stubCatalog) LogBlocked(_ context.Context, b core.BlockedRecord) error {
	c.blocked = append(c.blocked, b)
	return nil
}

func (c *stubCatalog) GetFeed(_ context.Context, name string) (core.Feed, error) {
	if _, ok := c.approved[name]; !ok {
		return core.Feed{}, core.ErrNotFound
	}
	return core.Feed{Name: name}, nil
}

func (c *stubCatalog) UpsertPackage(_ context.Context, ref core.PackageRef, _ string) (core.Package, error) {
	if c.pkgs == nil {
		c.pkgs = map[string]core.ID{}
	}
	id, ok := c.pkgs[ref.Name]
	if !ok {
		id = core.ID(len(c.pkgs) + 1)
		c.pkgs[ref.Name] = id
	}
	return core.Package{ID: id, Ref: ref}, nil
}

func (c *stubCatalog) DiscoverVersion(_ context.Context, v core.Version) (core.Version, error) {
	c.discovered = append(c.discovered, v.Ref.Name+"@"+v.Name)
	return v, nil
}

func (c *stubCatalog) GetVersion(_ context.Context, k core.VersionKey) (core.Version, error) {
	if slices.Contains(c.discovered, k.Ref.Name+"@"+k.Version) {
		return core.Version{Ref: k.Ref, Name: k.Version, State: core.StateDiscovered}, nil
	}
	return core.Version{}, core.ErrNotFound
}

func (c *stubCatalog) ApprovedVersions(_ context.Context, feed string, _ core.ID, _ time.Time) ([]core.Version, error) {
	return approvedOf(c.approved[feed]...), nil
}

type fixture struct {
	srv      *httptest.Server
	upstream *httptest.Server
	cat      *stubCatalog
	hits     atomic.Int32
	notMod   atomic.Int32
}

func newFixture(t *testing.T, approved map[string][]string) *fixture {
	t.Helper()
	f := &fixture{cat: &stubCatalog{approved: approved}}
	docs := map[string][]byte{
		"/tiny":             build("tiny", map[string]string{"latest": "2.0.0"}, "1.0.0", "1.1.0", "2.0.0"),
		"/@yardlock/tiny-c": build("@yardlock/tiny-c", map[string]string{"latest": "1.0.0"}, "1.0.0"),
	}
	f.upstream = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.hits.Add(1)
		p := r.URL.EscapedPath()
		if p == "/@yardlock%2ftiny-c" {
			p = "/@yardlock/tiny-c"
		}
		doc, ok := docs[p]
		if !ok || doc == nil {
			http.NotFound(w, r)
			return
		}
		if r.Header.Get("If-None-Match") == `"v1"` {
			f.notMod.Add(1)
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set("ETag", `"v1"`)
		_, _ = w.Write(doc)
	}))
	t.Cleanup(f.upstream.Close)
	ad := npm.New(core.AdapterDeps{Catalog: f.cat}, npm.Config{Upstream: f.upstream.URL, BaseURL: "https://yl.example"})
	mux := http.NewServeMux()
	ad.Mount(mux)
	f.srv = httptest.NewServer(mux)
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fixture) get(t *testing.T, path string, hdr ...string) (*http.Response, []byte) {
	t.Helper()
	req, _ := http.NewRequest(http.MethodGet, f.srv.URL+path, nil)
	for i := 0; i+1 < len(hdr); i += 2 {
		req.Header.Set(hdr[i], hdr[i+1])
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	var b strings.Builder
	buf := make([]byte, 4096)
	for {
		n, err := resp.Body.Read(buf)
		b.Write(buf[:n])
		if err != nil {
			break
		}
	}
	return resp, []byte(b.String())
}

func TestHandlerFiltersAndDiscovers(t *testing.T) {
	f := newFixture(t, map[string][]string{"prod": {"1.1.0"}, "staging": {}})
	resp, body := f.get(t, "/prod/npm/tiny")
	if resp.StatusCode != 200 {
		t.Fatalf("status %d: %s", resp.StatusCode, body)
	}
	var p packument
	if err := json.Unmarshal(body, &p); err != nil {
		t.Fatal(err)
	}
	if got := keys(p.Versions); len(got) != 1 || got[0] != "1.1.0" || p.Tags["latest"] != "1.1.0" {
		t.Fatalf("doc = %s", body)
	}
	if len(f.cat.discovered) != 3 {
		t.Fatalf("discovered = %v", f.cat.discovered)
	}

	f.get(t, "/prod/npm/tiny")
	if len(f.cat.discovered) != 3 || f.notMod.Load() != 1 {
		t.Fatalf("second request: discovered %d, 304s %d", len(f.cat.discovered), f.notMod.Load())
	}

	resp, _ = f.get(t, "/prod/npm/tiny", "If-None-Match", resp.Header.Get("ETag"))
	if resp.StatusCode != http.StatusNotModified {
		t.Fatalf("conditional status %d", resp.StatusCode)
	}
}

func TestHandlerAbbreviated(t *testing.T) {
	f := newFixture(t, map[string][]string{"prod": {"1.0.0"}})
	resp, body := f.get(t, "/prod/npm/tiny", "Accept", "application/vnd.npm.install-v1+json; q=1.0, application/json; q=0.8, */*")
	if resp.Header.Get("Content-Type") != "application/vnd.npm.install-v1+json" {
		t.Fatalf("content-type %q", resp.Header.Get("Content-Type"))
	}
	if strings.Contains(string(body), "readme") || !strings.Contains(string(body), `"1.0.0"`) {
		t.Fatalf("body = %s", body)
	}
}

func TestHandlerScopedForms(t *testing.T) {
	f := newFixture(t, map[string][]string{"prod": {"1.0.0"}})
	for _, path := range []string{"/prod/npm/@yardlock/tiny-c", "/prod/npm/@yardlock%2ftiny-c", "/prod/npm/@yardlock%2Ftiny-c"} {
		resp, body := f.get(t, path)
		if resp.StatusCode != 200 || !strings.Contains(string(body), "https://yl.example/prod/npm/@yardlock/tiny-c/-/tiny-c-1.0.0.tgz") {
			t.Fatalf("%s: %d %s", path, resp.StatusCode, body)
		}
	}
}

func TestHandlerNotFound(t *testing.T) {
	f := newFixture(t, map[string][]string{"prod": {}})
	for name, path := range map[string]string{
		"nothing approved": "/prod/npm/tiny",
		"unknown package":  "/prod/npm/nope",
		"unknown feed":     "/other/npm/tiny",
		"bad name":         "/prod/npm/a%2fb",
	} {
		resp, body := f.get(t, path)
		var e map[string]string
		if resp.StatusCode != 404 || json.Unmarshal(body, &e) != nil || e["error"] == "" {
			t.Fatalf("%s: %d %s", name, resp.StatusCode, body)
		}
	}
	resp, body := f.get(t, "/prod/npm/tiny")
	if n := len(f.cat.blocked); n == 0 || f.cat.blocked[n-1].Ref.Name != "tiny" || f.cat.blocked[n-1].WouldBlock {
		t.Fatalf("blocked log = %+v", f.cat.blocked)
	}
	if !strings.HasPrefix(resp.Header.Get("X-Yardlock-Request-URL"), "https://yl.example/requests/new?") || !strings.Contains(string(body), "request_url") {
		t.Fatalf("hint missing: %v %s", resp.Header, body)
	}
}

func TestFilterMetadataNeedsFeed(t *testing.T) {
	ad := npm.New(core.AdapterDeps{}, npm.Config{BaseURL: base})
	ref := core.PackageRef{Format: core.FormatNPM, Name: "tiny"}
	doc := build("tiny", nil, "1.0.0")
	if _, err := ad.FilterMetadata(context.Background(), "", ref, doc, approvedOf("1.0.0")); !errors.Is(err, core.ErrInvalid) {
		t.Fatalf("err = %v", err)
	}
	if _, err := ad.FilterMetadata(context.Background(), "prod", ref, doc, approvedOf("1.0.0")); err != nil {
		t.Fatal(err)
	}
}

func TestClientLimitsAndErrors(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/big" {
			_, _ = w.Write([]byte(strings.Repeat("x", 100)))
			return
		}
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()
	c := npm.NewClient(srv.URL)
	c.MaxMetadata = 10
	if _, _, err := c.Packument(context.Background(), "big"); !errors.Is(err, npm.ErrTooLarge) {
		t.Fatalf("err = %v", err)
	}
	if _, _, err := c.Packument(context.Background(), "boom"); !errors.Is(err, core.ErrUpstream) {
		t.Fatalf("err = %v", err)
	}
	if _, _, err := c.Packument(context.Background(), "../etc"); !errors.Is(err, core.ErrInvalid) {
		t.Fatalf("err = %v", err)
	}
	if got := c.PackumentURL("@a/b"); got != srv.URL+"/@a%2fb" {
		t.Fatalf("url = %s", got)
	}
}

func TestDiscoverChecksUpstream(t *testing.T) {
	f := &stubCatalog{approved: map[string][]string{}}
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/tiny" {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write(build("tiny", map[string]string{"latest": "2.0.0"}, "1.0.0", "2.0.0"))
	}))
	t.Cleanup(up.Close)
	ad := npm.New(core.AdapterDeps{Catalog: f}, npm.Config{Upstream: up.URL, BaseURL: "https://yl.example"})
	ref := core.PackageRef{Format: core.FormatNPM, Name: "tiny"}

	v, err := ad.Discover(t.Context(), core.VersionKey{Ref: ref, Version: "1.0.0"})
	if err != nil || v.Name != "1.0.0" || len(f.discovered) != 2 {
		t.Fatalf("discover 1.0.0: %v %v discovered=%v", v, err, f.discovered)
	}
	if _, err := ad.Discover(t.Context(), core.VersionKey{Ref: ref, Version: "9.9.9"}); !errors.Is(err, core.ErrNotFound) {
		t.Fatalf("unpublished version: %v", err)
	}
	if _, err := ad.Discover(t.Context(), core.VersionKey{Ref: core.PackageRef{Format: core.FormatNPM, Name: "absent"}, Version: "1.0.0"}); !errors.Is(err, core.ErrNotFound) {
		t.Fatalf("unknown package: %v", err)
	}
	if _, err := ad.Discover(t.Context(), core.VersionKey{Ref: core.PackageRef{Format: core.FormatNPM, Name: "../x"}, Version: "1"}); !errors.Is(err, core.ErrInvalid) {
		t.Fatalf("invalid name: %v", err)
	}
}
