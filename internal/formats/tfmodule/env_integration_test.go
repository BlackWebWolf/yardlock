//go:build integration

package tfmodule_test

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/BlackWebWolf/yardlock/internal/audit"
	blobfs "github.com/BlackWebWolf/yardlock/internal/blob/fs"
	"github.com/BlackWebWolf/yardlock/internal/catalog"
	"github.com/BlackWebWolf/yardlock/internal/core"
	"github.com/BlackWebWolf/yardlock/internal/formats/blocked"
	"github.com/BlackWebWolf/yardlock/internal/formats/tfmodule"
	"github.com/BlackWebWolf/yardlock/internal/pinning"
	"github.com/BlackWebWolf/yardlock/internal/provenance"
	"github.com/BlackWebWolf/yardlock/internal/testutil"
	"github.com/BlackWebWolf/yardlock/internal/upstreamhttp"
)

// httptest upstreams listen on loopback over plain http; allow them like an internal mirror.
func init() {
	upstreamhttp.SetDefault(upstreamhttp.Options{
		AllowCIDRs:     []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8"), netip.MustParsePrefix("::1/128")},
		AllowHTTPHosts: []string{"127.0.0.1", "localhost", "::1"},
	})
}

var ctx = context.Background()

const (
	token   = "ylk_test"
	commitA = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	commitB = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
)

// fakeRegistry is a module registry, an archive host (/files/) and codeload.github.com (/codeload/, reached
// through rewrite) in one server.
type fakeRegistry struct {
	*httptest.Server
	mu        sync.Mutex
	versions  map[string][]string // ns/name/system -> versions
	locations map[string]string   // ns/name/system@version -> X-Terraform-Get
	files     map[string][]byte   // path under /files/ or /codeload/
	asJSON    map[string]bool     // answer the download endpoint with 200 {"location"} (registry.opentofu.org style)
}

func newRegistry(t *testing.T) *fakeRegistry {
	r := &fakeRegistry{versions: map[string][]string{}, locations: map[string]string{}, files: map[string][]byte{}, asJSON: map[string]bool{}}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /.well-known/terraform.json", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, `{"modules.v1":"/v1/modules/"}`)
	})
	mux.HandleFunc("GET /v1/modules/{ns}/{name}/{sys}/versions", func(w http.ResponseWriter, req *http.Request) {
		r.mu.Lock()
		defer r.mu.Unlock()
		vs, ok := r.versions[req.PathValue("ns")+"/"+req.PathValue("name")+"/"+req.PathValue("sys")]
		if !ok {
			http.NotFound(w, req)
			return
		}
		var b strings.Builder
		b.WriteString(`{"modules":[{"versions":[`)
		for i, v := range vs {
			if i > 0 {
				b.WriteString(",")
			}
			b.WriteString(`{"version":"` + v + `"}`)
		}
		b.WriteString(`]}]}`)
		_, _ = io.WriteString(w, b.String())
	})
	mux.HandleFunc("GET /v1/modules/{ns}/{name}/{sys}/{version}/download", func(w http.ResponseWriter, req *http.Request) {
		r.mu.Lock()
		defer r.mu.Unlock()
		key := req.PathValue("ns") + "/" + req.PathValue("name") + "/" + req.PathValue("sys") + "@" + req.PathValue("version")
		loc, ok := r.locations[key]
		if !ok {
			http.NotFound(w, req)
			return
		}
		if r.asJSON[key] {
			_, _ = io.WriteString(w, `{"location":"`+loc+`"}`)
			return
		}
		w.Header().Set("X-Terraform-Get", loc)
		w.WriteHeader(http.StatusNoContent)
	})
	serve := func(w http.ResponseWriter, req *http.Request) {
		r.mu.Lock()
		b, ok := r.files[req.URL.Path]
		r.mu.Unlock()
		if !ok {
			http.NotFound(w, req)
			return
		}
		_, _ = w.Write(b)
	}
	mux.HandleFunc("GET /files/", serve)
	mux.HandleFunc("GET /codeload/", serve)
	r.Server = httptest.NewServer(mux)
	t.Cleanup(r.Close)
	return r
}

func (r *fakeRegistry) module(name string, versions ...string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.versions[name] = versions
}

func (r *fakeRegistry) set(key, loc string, path string, body []byte) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.locations[key] = loc
	if path != "" {
		r.files[path] = body
	}
}

// rewrite sends codeload.github.com requests to the fake registry.
type rewrite struct {
	to   *url.URL
	base http.RoundTripper
}

func (rw rewrite) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.URL.Host == "codeload.github.com" {
		req = req.Clone(req.Context())
		req.URL.Scheme, req.URL.Host, req.URL.Path = "http", rw.to.Host, "/codeload"+req.URL.Path
		req.Host = ""
	}
	return rw.base.RoundTrip(req)
}

func tarGz(t *testing.T, commit string, files map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	if commit != "" {
		check(t, tw.WriteHeader(&tar.Header{Typeflag: tar.TypeXGlobalHeader, Name: "pax_global_header",
			PAXRecords: map[string]string{"comment": commit}, Format: tar.FormatPAX}))
	}
	for name, body := range files {
		check(t, tw.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(body)), Typeflag: tar.TypeReg}))
		_, err := tw.Write([]byte(body))
		check(t, err)
	}
	check(t, tw.Close())
	check(t, gz.Close())
	return buf.Bytes()
}

func check(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func digestOf(b []byte) core.Digest {
	s := sha256.Sum256(b)
	return core.Digest("sha256:" + hex.EncodeToString(s[:]))
}

type env struct {
	t     *testing.T
	pool  *pgxpool.Pool
	cat   *catalog.Catalog
	blobs *blobfs.Store
	prov  *provenance.Store
	reg   *fakeRegistry
	now   time.Time
	cfg   tfmodule.Config
	deps  core.AdapterDeps
	// worker fetches as the pipeline does; srv serves an enforce gateway.
	worker *tfmodule.Adapter
	srv    *httptest.Server
	// fixtures
	net1, net2, vpc3 []byte
}

func newEnv(t *testing.T) *env {
	t.Helper()
	pool, err := pgxpool.New(ctx, testutil.StartPostgres(t))
	check(t, err)
	t.Cleanup(pool.Close)
	check(t, catalog.Migrate(ctx, pool))
	blobs, err := blobfs.New(t.TempDir())
	check(t, err)
	e := &env{t: t, pool: pool, blobs: blobs, reg: newRegistry(t), now: time.Now().UTC()}
	e.cat = catalog.New(pool, catalog.WithAudit(audit.AppendTx), catalog.WithClock(func() time.Time { return e.now }))
	e.prov = provenance.New(e.cat, blobs)
	to, _ := url.Parse(e.reg.URL)
	client := &http.Client{Transport: rewrite{to: to, base: upstreamhttp.DefaultTransport()}}
	fetcher, err := pinning.New(pinning.Config{Catalog: e.cat, Blobs: blobs, Audit: audit.New(pool), HTTP: client})
	check(t, err)
	up := tfmodule.NewUpstream(e.reg.URL)
	up.HTTP = client
	e.deps = core.AdapterDeps{Catalog: e.cat, Blobs: blobs, Audit: audit.New(pool), Now: func() time.Time { return e.now }}
	e.cfg = tfmodule.Config{Upstream: up, Fetcher: fetcher, Provenance: e.prov, Sources: e.prov, URLKey: bytes.Repeat([]byte{7}, 32)}
	e.worker = tfmodule.New(e.cfg, e.deps)

	e.net1 = tarGz(t, "", map[string]string{"main.tf": "# root\n", "modules/net/main.tf": "output \"net\" {\n  value = \"one\"\n}\n"})
	e.net2 = tarGz(t, "", map[string]string{"main.tf": "# root\n", "modules/net/main.tf": "output \"net\" {\n  value = \"two\"\n}\n"})
	e.vpc3 = tarGz(t, commitA, map[string]string{"terraform-aws-vpc-3.0.0/main.tf": "output \"vpc\" {\n  value = \"a\"\n}\n"})
	e.reg.module("acme/net/aws", "1.0.0", "2.0.0")
	e.reg.set("acme/net/aws@1.0.0", e.reg.URL+"/files/net-1.0.0.tar.gz//modules/net", "/files/net-1.0.0.tar.gz", e.net1)
	e.reg.set("acme/net/aws@2.0.0", "/files/net2//modules/net?archive=tar.gz", "/files/net2", e.net2)
	e.reg.asJSON["acme/net/aws@2.0.0"] = true
	e.reg.module("acme/vpc/aws", "3.0.0")
	e.reg.set("acme/vpc/aws@3.0.0", "git::https://github.com/acme/terraform-aws-vpc?ref=v3.0.0", "/codeload/acme/terraform-aws-vpc/tar.gz/v3.0.0", e.vpc3)
	e.reg.module("acme/bucket/aws", "1.0.0")
	e.reg.set("acme/bucket/aws@1.0.0", "s3::https://s3-eu-west-1.amazonaws.com/acme/bucket.zip", "", nil)

	e.srv = e.gateway(blocked.Enforce)
	return e
}

// gateway mounts an adapter like `yardlock serve`: registry routes behind a bearer token, the archive route open.
func (e *env) gateway(mode blocked.Mode) *httptest.Server {
	r := chi.NewRouter()
	srv := httptest.NewUnstartedServer(r)
	cfg := e.cfg
	cfg.Mode, cfg.BaseURL = mode, "http://"+srv.Listener.Addr().String()
	ad := tfmodule.New(cfg, e.deps)
	r.Group(func(r chi.Router) {
		r.Use(func(next http.Handler) http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				if req.Header.Get("Authorization") != "Bearer "+token {
					http.Error(w, "unauthorized", http.StatusUnauthorized)
					return
				}
				next.ServeHTTP(w, req)
			})
		})
		ad.Mount(r)
	})
	ad.MountPublic(r)
	srv.Start()
	e.t.Cleanup(srv.Close)
	return srv
}

func key(name, version string) core.VersionKey {
	return core.VersionKey{Ref: core.PackageRef{Format: core.FormatTerraformModule, Name: name}, Version: version}
}

// fetchApprove fetches like the pipeline, approves in feeds and promotes the blob.
func (e *env) fetchApprove(name, version string, feeds ...string) core.Version {
	t := e.t
	t.Helper()
	k := key(name, version)
	_, err := e.worker.FetchUpstream(ctx, k)
	check(t, err)
	v, err := e.cat.GetVersion(ctx, k)
	check(t, err)
	reviewer := core.Principal{Subject: "oidc:reviewer", Kind: core.PrincipalUser}
	step := func(from, to core.VersionState) {
		t.Helper()
		v, err = e.cat.Transition(ctx, core.TransitionInput{VersionID: v.ID, From: from, To: to, Actor: reviewer})
		check(t, err)
	}
	step(core.StateDiscovered, core.StateRequested)
	req, err := e.cat.CreateRequest(ctx, core.Request{Requester: core.Principal{Subject: "oidc:requester", Kind: core.PrincipalUser},
		Reason: "test", Feeds: feeds, Items: []core.RequestItem{{VersionID: v.ID}}})
	check(t, err)
	step(core.StateRequested, core.StateQuarantined)
	d, err := e.cat.RecordDecision(ctx, core.Decision{RequestItemID: req.Items[0].ID, VersionID: v.ID,
		Kind: core.DecisionApprove, Decider: reviewer, Feeds: feeds})
	check(t, err)
	step(core.StateQuarantined, core.StateApproved)
	for _, name := range feeds {
		f, err := e.cat.GetFeed(ctx, name)
		check(t, err)
		check(t, e.cat.ApproveInFeed(ctx, core.FeedApproval{FeedID: f.ID, VersionID: v.ID, DecisionID: d.ID}))
	}
	check(t, e.blobs.Promote(ctx, v.Digest))
	return v
}

func get(t *testing.T, rawURL string, auth bool) (int, http.Header, []byte) {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, rawURL, nil)
	check(t, err)
	if auth {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := http.DefaultClient.Do(req)
	check(t, err)
	defer func() { _ = resp.Body.Close() }()
	b, err := io.ReadAll(resp.Body)
	check(t, err)
	return resp.StatusCode, resp.Header, b
}

func (e *env) count(query string, args ...any) int {
	e.t.Helper()
	var n int
	check(e.t, e.pool.QueryRow(ctx, query, args...).Scan(&n))
	return n
}
