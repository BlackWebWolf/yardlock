//go:build integration

package gomod_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/prometheus/client_golang/prometheus"

	"github.com/BlackWebWolf/yardlock/internal/audit"
	"github.com/BlackWebWolf/yardlock/internal/blob/fs"
	"github.com/BlackWebWolf/yardlock/internal/catalog"
	"github.com/BlackWebWolf/yardlock/internal/core"
	"github.com/BlackWebWolf/yardlock/internal/formats/blocked"
	"github.com/BlackWebWolf/yardlock/internal/formats/gomod"
	"github.com/BlackWebWolf/yardlock/internal/pinning"
	"github.com/BlackWebWolf/yardlock/internal/provenance"
	"github.com/BlackWebWolf/yardlock/internal/scan/integrity"
	"github.com/BlackWebWolf/yardlock/internal/testutil"
	"github.com/BlackWebWolf/yardlock/internal/testutil/fakeupstream"
	"github.com/BlackWebWolf/yardlock/internal/upstreamhttp"
)

var (
	ctx       = context.Background()
	reviewer  = core.Principal{Subject: "oidc:reviewer", Kind: core.PrincipalUser}
	requester = core.Principal{Subject: "oidc:requester", Kind: core.PrincipalUser}
	t0        = time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC)
)

const (
	depPath = "example.com/Dep"
	libPath = "example.com/lib"
	oldPath = "example.com/old"
	pseudo  = "v0.0.0-20260102030405-abcdefabcdef"
)

func check(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func modules() []fakeupstream.GoModule {
	return []fakeupstream.GoModule{
		{Path: depPath, Version: "v1.0.0", Files: map[string]string{
			"go.mod": "module example.com/Dep\n\ngo 1.21\n", "dep.go": "package dep\n\nfunc X() string { return \"dep\" }\n"}},
		{Path: libPath, Version: "v1.1.0", Files: map[string]string{
			"go.mod": "module example.com/lib\n\ngo 1.21\n\nrequire example.com/Dep v1.0.0\n",
			"lib.go": "package lib\n\nimport dep \"example.com/Dep\"\n\nfunc Y() string { return dep.X() + \"+lib\" }\n"}},
		{Path: libPath, Version: "v1.2.0-rc.1", Files: map[string]string{"go.mod": "module example.com/lib\n", "lib.go": "package lib\n"}},
		{Path: libPath, Version: pseudo, Files: map[string]string{"go.mod": "module example.com/lib\n", "lib.go": "package lib\n"}},
		{Path: oldPath, Version: "v2.0.0+incompatible", Files: map[string]string{"old.go": "package old\n"}},
	}
}

type env struct {
	t     *testing.T
	cat   *catalog.Catalog
	blobs *fs.Store
	prov  *provenance.Store
	up    *fakeupstream.GoProxy
	ad    *gomod.Adapter
	feeds map[string]core.Feed
}

func newEnv(t *testing.T, mode blocked.Mode) *env {
	t.Helper()
	pool, err := pgxpool.New(ctx, testutil.StartPostgres(t))
	check(t, err)
	t.Cleanup(pool.Close)
	check(t, catalog.Migrate(ctx, pool))
	blobs, err := fs.New(t.TempDir())
	check(t, err)
	cat := catalog.New(pool, catalog.WithAudit(audit.AppendTx), catalog.WithClock(func() time.Time { return t0 }))
	f, err := pinning.New(pinning.Config{Catalog: cat, Blobs: blobs, Audit: audit.New(pool), Registerer: prometheus.NewRegistry()})
	check(t, err)
	e := &env{t: t, cat: cat, blobs: blobs, prov: provenance.New(cat, blobs), up: fakeupstream.NewGoProxy(t, modules()...), feeds: map[string]core.Feed{}}
	db, err := gomod.ParseSumDB(e.up.SumDBValue(), upstreamhttp.Default(), nil)
	check(t, err)
	e.ad, err = gomod.New(gomod.Config{Upstream: e.up.Proxy.URL, SumDB: db, Fetcher: f, BaseURL: "https://yardlock.example",
		Provenance: e.prov, Mode: mode, TempDir: t.TempDir()}, core.AdapterDeps{Catalog: cat, Blobs: blobs, Now: func() time.Time { return t0 }})
	check(t, err)
	feeds, err := cat.ListFeeds(ctx)
	check(t, err)
	for _, fd := range feeds {
		e.feeds[fd.Name] = fd
	}
	return e
}

func (e *env) handler() http.Handler {
	r := chi.NewRouter()
	e.ad.Mount(r)
	return r
}

// approve fetches k through the adapter (as the fetch job does) and walks it to approved in feeds.
func (e *env) approve(path, version string, feeds ...string) core.Version {
	t := e.t
	t.Helper()
	k := core.VersionKey{Ref: core.PackageRef{Format: core.FormatGo, Name: path}, Version: version}
	_, err := e.ad.FetchUpstream(ctx, k)
	check(t, err)
	v, err := e.cat.GetVersion(ctx, k)
	check(t, err)
	files, err := e.cat.ListFiles(ctx, v.ID)
	check(t, err)
	for _, f := range files {
		check(t, e.blobs.Promote(ctx, f.Digest))
	}
	step := func(from, to core.VersionState) {
		v, err = e.cat.Transition(ctx, core.TransitionInput{VersionID: v.ID, From: from, To: to, Actor: reviewer})
		check(t, err)
	}
	step(core.StateDiscovered, core.StateRequested)
	req, err := e.cat.CreateRequest(ctx, core.Request{Requester: requester, Feeds: feeds, Items: []core.RequestItem{{VersionID: v.ID}}})
	check(t, err)
	step(core.StateRequested, core.StateQuarantined)
	d, err := e.cat.RecordDecision(ctx, core.Decision{RequestItemID: req.Items[0].ID, VersionID: v.ID,
		Kind: core.DecisionApprove, Decider: reviewer, Feeds: feeds})
	check(t, err)
	step(core.StateQuarantined, core.StateApproved)
	for _, name := range feeds {
		check(t, e.cat.ApproveInFeed(ctx, core.FeedApproval{FeedID: e.feeds[name].ID, VersionID: v.ID, DecisionID: d.ID}))
	}
	return v
}

func get(t *testing.T, h http.Handler, path string) (int, []byte) {
	t.Helper()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
	return rec.Code, rec.Body.Bytes()
}

func (e *env) blocked(wouldBlock bool) []core.BlockedStat {
	st, err := e.cat.MostBlocked(ctx, core.BlockedFilter{WouldBlock: wouldBlock, Limit: 50})
	check(e.t, err)
	return st
}

func TestUnapprovedIsBlockedAndRecorded(t *testing.T) {
	e := newEnv(t, blocked.Enforce)
	h := e.handler()
	for _, p := range []string{"/prod/go/example.com/!dep/@v/v1.0.0.info", "/prod/go/example.com/!dep/@v/v1.0.0.mod",
		"/prod/go/example.com/!dep/@v/v1.0.0.zip", "/prod/go/example.com/!dep/@v/list", "/prod/go/example.com/!dep/@latest"} {
		code, body := get(t, h, p)
		if code != http.StatusNotFound || !strings.Contains(string(body), "not approved") ||
			!strings.Contains(string(body), "https://yardlock.example/requests/new?") || !strings.Contains(string(body), "package=example.com%2FDep") {
			t.Fatalf("%s: %d %q", p, code, body)
		}
	}
	st := e.blocked(false)
	var versioned bool
	for _, s := range st {
		if s.Ref.Format != core.FormatGo || s.Ref.Name != depPath {
			t.Fatalf("blocked %+v", s)
		}
		versioned = versioned || (s.Version == "v1.0.0" && s.Count == 3)
	}
	if !versioned {
		t.Fatalf("v1.0.0 not recorded three times: %+v", st)
	}
	if n := e.up.Hits(".zip"); n != 0 {
		t.Fatalf("enforce mode downloaded %d zips", n)
	}
	if code, _ := get(t, h, "/prod/go/example.com/!dep/@v/master.info"); code != http.StatusNotFound {
		t.Fatalf("query: %d", code)
	}
}

func TestApprovedServedWithPinnedBytes(t *testing.T) {
	e := newEnv(t, blocked.Enforce)
	h := e.handler()
	v := e.approve(depPath, "v1.0.0", "prod")
	e.approve(libPath, "v1.1.0", "prod")
	e.approve(libPath, pseudo, "prod")
	e.approve(oldPath, "v2.0.0+incompatible", "prod")

	if code, body := get(t, h, "/prod/go/example.com/!dep/@v/v1.0.0.zip"); code != http.StatusOK || !bytes.Equal(body, e.up.Zip(depPath, "v1.0.0")) {
		t.Fatalf("zip: %d (%d bytes)", code, len(body))
	}
	if code, body := get(t, h, "/prod/go/example.com/!dep/@v/v1.0.0.mod"); code != http.StatusOK || !bytes.Equal(body, e.up.Mod(depPath, "v1.0.0")) {
		t.Fatalf("mod: %d %q", code, body)
	}
	code, body := get(t, h, "/prod/go/example.com/!dep/@v/v1.0.0.info")
	var info struct{ Version string }
	if code != http.StatusOK || json.Unmarshal(body, &info) != nil || info.Version != "v1.0.0" {
		t.Fatalf("info: %d %q", code, body)
	}
	if code, body := get(t, h, "/prod/go/example.com/lib/@v/list"); code != http.StatusOK || string(body) != "v1.1.0\n" {
		t.Fatalf("list: %d %q (pseudo-versions are not listed, v1.2.0-rc.1 is not approved)", code, body)
	}
	if code, body := get(t, h, "/prod/go/example.com/lib/@latest"); code != http.StatusOK || !strings.Contains(string(body), `"v1.1.0"`) {
		t.Fatalf("latest: %d %q", code, body)
	}
	if code, _ := get(t, h, "/prod/go/example.com/lib/@v/"+pseudo+".zip"); code != http.StatusOK {
		t.Fatalf("pseudo zip: %d", code)
	}
	if code, body := get(t, h, "/prod/go/example.com/old/@v/v2.0.0+incompatible.mod"); code != http.StatusOK || string(body) != "module example.com/old\n" {
		t.Fatalf("+incompatible mod (synthesized upstream for a module without go.mod): %d %q", code, body)
	}
	if code, _ := get(t, h, "/staging/go/example.com/!dep/@v/v1.0.0.zip"); code != http.StatusNotFound {
		t.Fatalf("other feed: %d", code)
	}
	if code, _ := get(t, h, "/prod/go/example.com/lib/@v/v1.2.0-rc.1.zip"); code != http.StatusNotFound {
		t.Fatalf("unapproved sibling: %d", code)
	}

	files, err := e.cat.ListFiles(ctx, v.ID)
	check(t, err)
	if len(files) != 3 {
		t.Fatalf("files %+v", files)
	}
	v, err = e.cat.GetVersionByID(ctx, v.ID)
	check(t, err)
	if v.UpstreamPublishedAt == nil || v.Digest == "" {
		t.Fatalf("version %+v", v)
	}
	a := core.Artifact{Version: v, Files: files, Open: func(ctx context.Context, f core.VersionFile) (io.ReadCloser, error) {
		rc, _, err := e.blobs.Get(ctx, core.ZoneApproved, f.Digest)
		return rc, err
	}}
	verdict, err := integrity.New(integrity.Config{Source: e.prov}).Scan(ctx, a)
	check(t, err)
	if verdict.Status != core.VerdictPass {
		t.Fatalf("integrity %+v", verdict)
	}
}

func TestSumDBMismatchRefusesPin(t *testing.T) {
	e := newEnv(t, blocked.Enforce)
	e.up.Tamper("v1.0.0", true)
	k := core.VersionKey{Ref: core.PackageRef{Format: core.FormatGo, Name: depPath}, Version: "v1.0.0"}
	_, err := e.ad.FetchUpstream(ctx, k)
	if !errors.Is(err, core.ErrDigestMismatch) {
		t.Fatalf("err = %v", err)
	}
	v, err := e.cat.GetVersion(ctx, k)
	check(t, err)
	if v.Digest != "" {
		t.Fatalf("tampered zip pinned as %s", v.Digest)
	}
	files, err := e.cat.ListFiles(ctx, v.ID)
	check(t, err)
	for _, f := range files {
		if strings.HasSuffix(f.Path, ".zip") {
			t.Fatalf("zip file recorded: %+v", f)
		}
	}
}

func TestDiscover(t *testing.T) {
	e := newEnv(t, blocked.Enforce)
	v, err := e.ad.Discover(ctx, core.VersionKey{Ref: core.PackageRef{Format: core.FormatGo, Name: depPath}, Version: "v1.0.0"})
	check(t, err)
	if v.State != core.StateDiscovered || v.UpstreamPublishedAt == nil {
		t.Fatalf("version %+v", v)
	}
	if _, err := e.ad.Discover(ctx, core.VersionKey{Ref: core.PackageRef{Format: core.FormatGo, Name: depPath}, Version: "v9.0.0"}); !errors.Is(err, core.ErrNotFound) {
		t.Fatalf("missing: %v", err)
	}
	if _, err := e.ad.Discover(ctx, core.VersionKey{Ref: core.PackageRef{Format: core.FormatGo, Name: "Bad/Path"}, Version: "v1.0.0"}); !errors.Is(err, core.ErrInvalid) {
		t.Fatalf("bad path: %v", err)
	}
}

func TestShadowServesAndRecords(t *testing.T) {
	e := newEnv(t, blocked.Shadow)
	h := e.handler()
	if code, body := get(t, h, "/prod/go/example.com/lib/@v/list"); code != http.StatusOK || string(body) != "v1.1.0\nv1.2.0-rc.1\n" {
		t.Fatalf("list: %d %q", code, body)
	}
	for _, ext := range []string{".info", ".mod", ".zip"} {
		code, body := get(t, h, "/prod/go/example.com/!dep/@v/v1.0.0"+ext)
		if code != http.StatusOK {
			t.Fatalf("%s: %d %q", ext, code, body)
		}
		if ext == ".zip" && !bytes.Equal(body, e.up.Zip(depPath, "v1.0.0")) {
			t.Fatal("zip bytes differ")
		}
	}
	if n := e.up.Hits(".zip"); n != 1 {
		t.Fatalf("upstream zip fetched %d times", n)
	}
	st := e.blocked(true)
	if len(st) != 1 || st[0].Version != "v1.0.0" || st[0].Count != 3 || !st[0].WouldBlock {
		t.Fatalf("would-block %+v", st)
	}
	e.up.Tamper("v1.1.0", true)
	if code, _ := get(t, h, "/prod/go/example.com/lib/@v/v1.1.0.zip"); code == http.StatusOK {
		t.Fatal("shadow served bytes the checksum database does not list")
	}
}

// TestGoToolchain drives the real go command through the gateway: GOPROXY is the feed, the checksum database is
// reached through the gateway's /sumdb/ proxy.
func TestGoToolchain(t *testing.T) {
	gobin, err := exec.LookPath("go")
	if err != nil {
		t.Skip("go not installed")
	}
	e := newEnv(t, blocked.Enforce)
	srv := httptest.NewServer(e.handler())
	defer srv.Close()
	dir := t.TempDir()
	app := filepath.Join(dir, "app")
	check(t, os.MkdirAll(app, 0o755))
	check(t, os.WriteFile(filepath.Join(app, "go.mod"), []byte("module app\n\ngo 1.21\n\nrequire example.com/lib v1.1.0\n"), 0o644))
	check(t, os.WriteFile(filepath.Join(app, "main.go"), []byte("package main\n\nimport \"example.com/lib\"\n\nfunc main() { println(lib.Y()) }\n"), 0o644))
	run := func(args ...string) (string, error) {
		cmd := exec.Command(gobin, args...)
		cmd.Dir = app
		cmd.Env = []string{
			"HOME=" + dir, "PATH=" + os.Getenv("PATH"), "GOPATH=" + filepath.Join(dir, "gopath"), "GOMODCACHE=" + filepath.Join(dir, "modcache"),
			"GOCACHE=" + filepath.Join(dir, "gocache"), "GOENV=off", "GOTOOLCHAIN=local", "GOFLAGS=-mod=mod -modcacherw", "GONOSUMDB=", "GOPRIVATE=",
			"GOPROXY=" + srv.URL + "/prod/go", "GOSUMDB=" + e.up.Key, "GOINSECURE=", "CGO_ENABLED=0",
		}
		out, err := cmd.CombinedOutput()
		return string(out), err
	}

	out, err := run("build", "./...")
	if err == nil || !strings.Contains(out, "not approved in this feed") || !strings.Contains(out, "requests/new?") {
		t.Fatalf("unapproved build: %v\n%s", err, out)
	}
	e.approve(libPath, "v1.1.0", "prod")
	out, err = run("build", "./...")
	if err == nil || !strings.Contains(out, "example.com/!dep") && !strings.Contains(out, "example.com/Dep") {
		t.Fatalf("build without the approved dependency: %v\n%s", err, out)
	}
	e.approve(depPath, "v1.0.0", "prod")
	if out, err = run("build", "-o", filepath.Join(dir, "app.bin"), "."); err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}
	sum, err := os.ReadFile(filepath.Join(app, "go.sum"))
	check(t, err)
	if !strings.Contains(string(sum), "example.com/Dep v1.0.0 h1:") || !strings.Contains(string(sum), "example.com/lib v1.1.0/go.mod h1:") {
		t.Fatalf("go.sum %s", sum)
	}
	out, err = run("mod", "download", "-json", "example.com/Dep@v1.0.0")
	if err != nil || !strings.Contains(out, `"Version": "v1.0.0"`) {
		t.Fatalf("mod download: %v\n%s", err, out)
	}
}
