//go:build integration

package helm_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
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
	"go.yaml.in/yaml/v3"

	"github.com/BlackWebWolf/yardlock/internal/audit"
	"github.com/BlackWebWolf/yardlock/internal/blob/fs"
	"github.com/BlackWebWolf/yardlock/internal/catalog"
	"github.com/BlackWebWolf/yardlock/internal/core"
	"github.com/BlackWebWolf/yardlock/internal/formats/blocked"
	"github.com/BlackWebWolf/yardlock/internal/formats/helm"
	"github.com/BlackWebWolf/yardlock/internal/formats/oci"
	"github.com/BlackWebWolf/yardlock/internal/pinning"
	"github.com/BlackWebWolf/yardlock/internal/provenance"
	"github.com/BlackWebWolf/yardlock/internal/scan/helmimages"
	"github.com/BlackWebWolf/yardlock/internal/scan/integrity"
	"github.com/BlackWebWolf/yardlock/internal/testutil"
	"github.com/BlackWebWolf/yardlock/internal/testutil/fakeupstream"
)

var (
	ctx       = context.Background()
	reviewer  = core.Principal{Subject: "oidc:reviewer", Kind: core.PrincipalUser}
	requester = core.Principal{Subject: "oidc:requester", Kind: core.PrincipalUser}
	t0        = time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC)
)

const ociHost = "charts.registry.test"

func check(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

type env struct {
	t       *testing.T
	cat     *catalog.Catalog
	blobs   *fs.Store
	prov    *provenance.Store
	repo    *fakeupstream.HelmRepo
	reg     *fakeupstream.OCI
	feeds   map[string]core.Feed
	adapter map[blocked.Mode]*helm.Adapter
	oci     map[blocked.Mode]*oci.Adapter
}

func newEnv(t *testing.T, keyring bool) *env {
	t.Helper()
	pool, err := pgxpool.New(ctx, testutil.StartPostgres(t))
	check(t, err)
	t.Cleanup(pool.Close)
	check(t, catalog.Migrate(ctx, pool))
	blobs, err := fs.New(t.TempDir())
	check(t, err)
	cat := catalog.New(pool, catalog.WithAudit(audit.AppendTx), catalog.WithClock(func() time.Time { return t0 }))
	e := &env{t: t, cat: cat, blobs: blobs, prov: provenance.New(cat, blobs), repo: fakeupstream.NewHelmRepo(t), reg: fakeupstream.NewOCI(t),
		feeds: map[string]core.Feed{}, adapter: map[blocked.Mode]*helm.Adapter{}, oci: map[blocked.Mode]*oci.Adapter{}}
	feeds, err := cat.ListFeeds(ctx)
	check(t, err)
	for _, fd := range feeds {
		e.feeds[fd.Name] = fd
	}
	var ring []byte
	if keyring {
		ring = e.repo.Keyring
	}
	v, err := helm.NewVerifier(ring, e.prov)
	check(t, err)
	deps := core.AdapterDeps{Catalog: cat, Blobs: blobs, Audit: audit.New(pool), Now: func() time.Time { return t0 }}
	for _, mode := range []blocked.Mode{blocked.Enforce, blocked.Shadow} {
		up, err := oci.NewUpstream(oci.UpstreamConfig{Endpoints: map[string]string{ociHost: e.reg.Host}, Registerer: prometheus.NewRegistry()})
		check(t, err)
		of, err := pinning.New(pinning.Config{Catalog: cat, Blobs: blobs, Audit: deps.Audit, HTTP: up.Client()})
		check(t, err)
		e.oci[mode] = oci.New(deps, cat, oci.WithUpstream(up, of), oci.WithMode(mode), oci.WithBaseURL("https://yardlock.example"), oci.WithCharts(v.Check))
		hf, err := pinning.New(pinning.Config{Catalog: cat, Blobs: blobs, Audit: deps.Audit})
		check(t, err)
		e.adapter[mode], err = helm.New(helm.Config{Repositories: map[string]string{"acme": e.repo.URL}, Fetcher: hf, OCI: e.oci[mode], Verifier: v,
			BaseURL: "https://yardlock.example", Provenance: e.prov, Stored: cat, Mode: mode}, deps)
		check(t, err)
	}
	return e
}

func (e *env) handler(mode blocked.Mode) http.Handler {
	r := chi.NewRouter()
	e.adapter[mode].Mount(r)
	e.oci[mode].Mount(r)
	return r
}

func httpKey(chart, version string) core.VersionKey {
	return core.VersionKey{Ref: core.PackageRef{Format: core.FormatHelm, Name: "acme/" + chart}, Version: version}
}

func ociKey(version string) core.VersionKey {
	return core.VersionKey{Ref: core.PackageRef{Format: core.FormatHelm, Name: ociHost + "/charts/demo"}, Version: version}
}

// approve promotes every file of the version and walks it to approved in feeds.
func (e *env) approve(k core.VersionKey, feeds ...string) core.Version {
	t := e.t
	t.Helper()
	v, err := e.cat.GetVersion(ctx, k)
	check(t, err)
	files, err := e.cat.ListFiles(ctx, v.ID)
	check(t, err)
	for _, f := range files {
		check(t, e.blobs.Promote(ctx, f.Digest))
	}
	step := func(from, to core.VersionState) {
		var err error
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

func (e *env) artifact(k core.VersionKey) core.Artifact {
	v, err := e.cat.GetVersion(ctx, k)
	check(e.t, err)
	files, err := e.cat.ListFiles(ctx, v.ID)
	check(e.t, err)
	return core.Artifact{Version: v, Files: files, Open: func(ctx context.Context, f core.VersionFile) (io.ReadCloser, error) {
		rc, _, err := e.blobs.Get(ctx, core.ZoneQuarantine, f.Digest)
		return rc, err
	}}
}

func get(t *testing.T, h http.Handler, path string) (int, []byte, http.Header) {
	t.Helper()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
	return rec.Code, rec.Body.Bytes(), rec.Header()
}

func digestOf(b []byte) core.Digest {
	s := sha256.Sum256(b)
	return core.Digest("sha256:" + hex.EncodeToString(s[:]))
}

type servedIndex struct {
	Entries map[string][]struct {
		Version string   `yaml:"version"`
		Digest  string   `yaml:"digest"`
		URLs    []string `yaml:"urls"`
		Desc    string   `yaml:"description"`
	} `yaml:"entries"`
}

func index(t *testing.T, h http.Handler, feed string) servedIndex {
	t.Helper()
	code, body, _ := get(t, h, "/"+feed+"/helm/acme/index.yaml")
	if code != http.StatusOK {
		t.Fatalf("index = %d %s", code, body)
	}
	var ix servedIndex
	check(t, yaml.Unmarshal(body, &ix))
	return ix
}

func (e *env) blockedCount(wouldBlock bool) []core.BlockedStat {
	st, err := e.cat.MostBlocked(ctx, core.BlockedFilter{WouldBlock: wouldBlock})
	check(e.t, err)
	return st
}

func TestHTTPRepository(t *testing.T) {
	e := newEnv(t, true)
	h := e.handler(blocked.Enforce)
	a := e.adapter[blocked.Enforce]
	demo := e.repo.Chart("demo", "0.1.0")
	const path = "/prod/helm/acme/charts/demo/0.1.0/demo-0.1.0.tgz"

	if ix := index(t, h, "prod"); len(ix.Entries) != 0 {
		t.Fatalf("index before approval = %+v", ix)
	}
	code, msg, hdr := get(t, h, path)
	want := "https://yardlock.example/requests/new?feed=prod&format=helm&package=acme%2Fdemo&version=0.1.0"
	if code != http.StatusNotFound || hdr.Get("X-Yardlock-Request-URL") != want || !bytes.Contains(msg, []byte(want)) ||
		!bytes.Contains(msg, []byte("yardlock why helm acme/demo 0.1.0")) {
		t.Fatalf("unapproved = %d %s %v", code, msg, hdr)
	}
	if st := e.blockedCount(false); len(st) != 1 || st[0].Ref.Format != core.FormatHelm || st[0].Ref.Name != "acme/demo" || st[0].Version != "0.1.0" {
		t.Fatalf("blocked = %+v", st)
	}
	if code, _, _ := get(t, h, "/prod/helm/nope/index.yaml"); code != http.StatusNotFound {
		t.Fatalf("unknown alias = %d", code)
	}

	uv, err := a.FetchUpstream(ctx, httpKey("demo", "0.1.0"))
	check(t, err)
	if len(uv.Files) != 2 || uv.Files[0].Digest != digestOf(demo.TGZ) || uv.Files[1].Path != "demo-0.1.0.tgz.prov" || uv.PublishedAt == nil {
		t.Fatalf("fetched = %+v", uv)
	}
	v, err := e.cat.GetVersion(ctx, httpKey("demo", "0.1.0"))
	check(t, err)
	if v.Digest != digestOf(demo.TGZ) {
		t.Fatalf("pinned digest %s", v.Digest)
	}
	iv, err := integrity.New(integrity.Config{Source: e.prov}).Scan(ctx, e.artifact(httpKey("demo", "0.1.0")))
	check(t, err)
	if iv.Status != core.VerdictPass {
		t.Fatalf("integrity = %s %s %+v", iv.Status, iv.Summary, iv.Findings)
	}
	hv, err := (&helmimages.Scanner{}).Scan(ctx, e.artifact(httpKey("demo", "0.1.0")))
	check(t, err)
	if hv.Status != core.VerdictPass || !strings.Contains(hv.Summary, "docker.io/library/nginx:1.25.0") ||
		!strings.Contains(hv.Summary, "busybox:1.36") || !strings.Contains(hv.Summary, "alpine:3.20") {
		t.Fatalf("helm-images = %s", hv.Summary)
	}

	if code, _, _ := get(t, h, path); code != http.StatusNotFound {
		t.Fatalf("quarantined served = %d", code)
	}
	e.approve(httpKey("demo", "0.1.0"), "prod")
	ix := index(t, h, "prod")
	if len(ix.Entries) != 1 || len(ix.Entries["demo"]) != 1 {
		t.Fatalf("index = %+v", ix)
	}
	got := ix.Entries["demo"][0]
	if got.Version != "0.1.0" || "sha256:"+got.Digest != string(digestOf(demo.TGZ)) || got.Desc != "demo chart" ||
		len(got.URLs) != 1 || got.URLs[0] != "charts/demo/0.1.0/demo-0.1.0.tgz" {
		t.Fatalf("entry = %+v", got)
	}
	if ix := index(t, h, "staging"); len(ix.Entries) != 0 {
		t.Fatalf("staging index = %+v", ix)
	}
	code, body, _ := get(t, h, path)
	if code != http.StatusOK || !bytes.Equal(body, demo.TGZ) {
		t.Fatalf("approved = %d (%d bytes)", code, len(body))
	}
	code, body, _ = get(t, h, path+".prov")
	if code != http.StatusOK || !bytes.Equal(body, demo.Prov) {
		t.Fatalf("prov = %d", code)
	}
	if code, _, _ := get(t, h, "/prod/helm/acme/charts/demo/0.1.0/other.tgz"); code != http.StatusNotFound {
		t.Fatalf("odd file name = %d", code)
	}

	t.Run("discover canonicalises repository URLs", func(t *testing.T) {
		v, err := a.Discover(ctx, core.VersionKey{Ref: core.PackageRef{Format: core.FormatHelm, Name: e.repo.URL + "/other"}, Version: "1.0.0"})
		check(t, err)
		if v.Ref.Name != "acme/other" || v.Name != "1.0.0" || v.UpstreamPublishedAt == nil {
			t.Fatalf("discovered %+v", v)
		}
		if _, err := a.Discover(ctx, httpKey("other", "9.9.9")); !errors.Is(err, core.ErrNotFound) {
			t.Fatalf("unknown version: %v", err)
		}
		if _, err := a.Discover(ctx, core.VersionKey{Ref: core.PackageRef{Format: core.FormatHelm, Name: "nope/x"}, Version: "1.0.0"}); !errors.Is(err, core.ErrNotFound) {
			t.Fatalf("unknown alias: %v", err)
		}
	})

	t.Run("absolute chart URL without provenance", func(t *testing.T) {
		uv, err := a.FetchUpstream(ctx, httpKey("demo", "0.2.0"))
		check(t, err)
		if len(uv.Files) != 1 || uv.Files[0].Digest != digestOf(e.repo.Chart("demo", "0.2.0").TGZ) {
			t.Fatalf("fetched = %+v", uv)
		}
	})

	t.Run("tampered archive is refused", func(t *testing.T) {
		e.repo.SetTampered("other-1.0.0.tgz", true)
		defer e.repo.SetTampered("other-1.0.0.tgz", false)
		if _, err := a.FetchUpstream(ctx, httpKey("other", "1.0.0")); !errors.Is(err, core.ErrDigestMismatch) {
			t.Fatalf("tampered: %v", err)
		}
	})
}

func TestHTTPProvenanceSignature(t *testing.T) {
	e := newEnv(t, true)
	a := e.adapter[blocked.Enforce]
	demo := e.repo.Chart("demo", "0.1.0")
	other, err := fakeupstream.NewHelmRepoSigner()
	check(t, err)
	e.repo.SetProv("demo", "0.1.0", fakeupstream.SignChart(t, other, "demo", "0.1.0", demo.TGZ))
	_, err = a.FetchUpstream(ctx, httpKey("demo", "0.1.0"))
	if !errors.Is(err, core.ErrInvalid) || !errors.Is(err, helm.ErrProvenance) {
		t.Fatalf("foreign signature: %v", err)
	}
	if f, _ := e.cat.GetVersion(ctx, httpKey("demo", "0.1.0")); f.Digest != "" {
		t.Fatalf("pinned despite a bad signature: %+v", f)
	}

	e.repo.SetProv("demo", "0.1.0", fakeupstream.SignChart(t, e.repo.Signer, "demo", "0.1.0", []byte("other bytes")))
	if _, err := a.FetchUpstream(ctx, httpKey("demo", "0.1.0")); !errors.Is(err, core.ErrDigestMismatch) {
		t.Fatalf("prov of other bytes: %v", err)
	}
}

func TestHTTPShadow(t *testing.T) {
	e := newEnv(t, false)
	h := e.handler(blocked.Shadow)
	ix := index(t, h, "prod")
	if len(ix.Entries["demo"]) != 2 || len(ix.Entries["other"]) != 1 || ix.Entries["demo"][0].URLs[0] != "charts/demo/0.2.0/demo-0.2.0.tgz" {
		t.Fatalf("shadow index = %+v", ix)
	}
	code, body, _ := get(t, h, "/prod/helm/acme/charts/other/1.0.0/other-1.0.0.tgz")
	if code != http.StatusOK || !bytes.Equal(body, e.repo.Chart("other", "1.0.0").TGZ) {
		t.Fatalf("shadow served = %d", code)
	}
	if st := e.blockedCount(true); len(st) != 1 || !st[0].WouldBlock || st[0].Ref.Name != "acme/other" {
		t.Fatalf("would-block = %+v", st)
	}
	v, err := e.cat.GetVersion(ctx, httpKey("other", "1.0.0"))
	check(t, err)
	if v.State == core.StateApproved || v.Digest == "" {
		t.Fatalf("shadow version = %+v", v)
	}
}

func TestOCIChart(t *testing.T) {
	e := newEnv(t, true)
	demo := e.repo.Chart("demo", "0.1.0")
	manifest := e.reg.PushChart("charts/demo", "demo", "0.1.0", demo.TGZ, demo.Prov)
	h := e.handler(blocked.Enforce)
	base := "/v2/prod/" + ociHost + "/charts/demo"

	code, body, hdr := get(t, h, base+"/manifests/0.1.0")
	want := "https://yardlock.example/requests/new?feed=prod&format=helm&package=" + ociHost + "%2Fcharts%2Fdemo&version=0.1.0"
	if code != http.StatusNotFound || hdr.Get("X-Yardlock-Request-URL") != want {
		t.Fatalf("unapproved = %d %s %v", code, body, hdr)
	}
	if st := e.blockedCount(false); len(st) != 1 || st[0].Ref.Format != core.FormatHelm || st[0].Version != "0.1.0" {
		t.Fatalf("blocked = %+v", st)
	}

	t.Run("requested as oci it is refused", func(t *testing.T) {
		_, err := e.oci[blocked.Enforce].FetchUpstream(ctx, core.VersionKey{Ref: core.PackageRef{Format: core.FormatOCI, Name: ociHost + "/charts/demo"}, Version: "0.1.0"})
		if !errors.Is(err, oci.ErrHelmChart) || !errors.Is(err, core.ErrInvalid) || !strings.Contains(err.Error(), "helm:"+ociHost+"/charts/demo") {
			t.Fatalf("oci fetch of a chart: %v", err)
		}
	})

	a := e.adapter[blocked.Enforce]
	v, err := a.Discover(ctx, core.VersionKey{Ref: core.PackageRef{Format: core.FormatHelm, Name: "oci://" + ociHost + "/charts/demo"}, Version: "0.1.0"})
	check(t, err)
	if v.Ref != ociKey("0.1.0").Ref {
		t.Fatalf("discovered %+v", v)
	}
	uv, err := a.FetchUpstream(ctx, ociKey("0.1.0"))
	check(t, err)
	if len(uv.Files) != 4 || uv.Files[0].Digest != core.Digest(manifest.String()) || uv.Files[2].Digest != digestOf(demo.TGZ) {
		t.Fatalf("fetched = %+v", uv)
	}
	if v, _ = e.cat.GetVersion(ctx, ociKey("0.1.0")); v.Digest != core.Digest(manifest.String()) {
		t.Fatalf("pinned %s", v.Digest)
	}
	iv, err := integrity.New(integrity.Config{Source: e.prov}).Scan(ctx, e.artifact(ociKey("0.1.0")))
	check(t, err)
	if iv.Status != core.VerdictPass {
		t.Fatalf("integrity = %s %s %+v", iv.Status, iv.Summary, iv.Findings)
	}

	e.approve(ociKey("0.1.0"), "prod")
	code, body, hdr = get(t, h, base+"/manifests/0.1.0")
	if code != http.StatusOK || hdr.Get("Docker-Content-Digest") != manifest.String() || digestOf(body) != core.Digest(manifest.String()) {
		t.Fatalf("manifest = %d %v", code, hdr)
	}
	code, body, _ = get(t, h, base+"/blobs/"+string(digestOf(demo.TGZ)))
	if code != http.StatusOK || !bytes.Equal(body, demo.TGZ) {
		t.Fatalf("chart blob = %d", code)
	}
	code, body, _ = get(t, h, base+"/tags/list")
	if code != http.StatusOK || !bytes.Contains(body, []byte(`"0.1.0"`)) {
		t.Fatalf("tags = %d %s", code, body)
	}
	if code, _, _ := get(t, h, "/v2/staging/"+ociHost+"/charts/demo/manifests/0.1.0"); code != http.StatusNotFound {
		t.Fatalf("staging = %d", code)
	}
}

func TestOCIChartShadow(t *testing.T) {
	e := newEnv(t, false)
	demo := e.repo.Chart("demo", "0.1.0")
	manifest := e.reg.PushChart("charts/demo", "demo", "0.1.0", demo.TGZ, nil)
	h := e.handler(blocked.Shadow)
	code, _, hdr := get(t, h, "/v2/prod/"+ociHost+"/charts/demo/manifests/0.1.0")
	if code != http.StatusOK || hdr.Get("Docker-Content-Digest") != manifest.String() {
		t.Fatalf("shadow manifest = %d %v", code, hdr)
	}
	v, err := e.cat.GetVersion(ctx, ociKey("0.1.0"))
	check(t, err)
	if v.Digest != core.Digest(manifest.String()) || v.State == core.StateApproved {
		t.Fatalf("shadow version = %+v", v)
	}
	if st := e.blockedCount(true); len(st) != 1 || st[0].Ref.Format != core.FormatHelm || st[0].Version != "0.1.0" {
		t.Fatalf("would-block = %+v", st)
	}
}

// TestHelmCLI pulls through Yardlock with the real helm client: a classic repository with --verify against the
// publisher keyring, and an OCI chart.
func TestHelmCLI(t *testing.T) {
	bin, err := exec.LookPath("helm")
	if err != nil {
		t.Skip("helm not installed")
	}
	e := newEnv(t, true)
	demo := e.repo.Chart("demo", "0.1.0")
	e.reg.PushChart("charts/demo", "demo", "0.1.0", demo.TGZ, demo.Prov)
	srv := httptest.NewServer(e.handler(blocked.Enforce))
	t.Cleanup(srv.Close)
	dir := t.TempDir()
	keyring := filepath.Join(dir, "pubring.gpg")
	check(t, os.WriteFile(keyring, e.repo.Keyring, 0o600))
	helmCmd := func(args ...string) (string, error) {
		cmd := exec.Command(bin, args...)
		cmd.Env = []string{"HOME=" + dir, "PATH=/usr/bin:/bin", "HELM_CACHE_HOME=" + filepath.Join(dir, "cache"),
			"HELM_CONFIG_HOME=" + filepath.Join(dir, "config"), "HELM_DATA_HOME=" + filepath.Join(dir, "data")}
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	repoURL := srv.URL + "/prod/helm/acme"
	pull := func(dest string, args ...string) (string, error) {
		check(t, os.MkdirAll(dest, 0o700))
		return helmCmd(append([]string{"pull", "--destination", dest}, args...)...)
	}

	out, err := pull(filepath.Join(dir, "blocked"), "demo", "--repo", repoURL, "--version", "0.1.0")
	if err == nil || !strings.Contains(out, "demo") {
		t.Fatalf("unapproved pull succeeded: %s", out)
	}
	t.Logf("unapproved pull: %s", out)

	_, err = e.adapter[blocked.Enforce].FetchUpstream(ctx, httpKey("demo", "0.1.0"))
	check(t, err)
	e.approve(httpKey("demo", "0.1.0"), "prod")
	dest := filepath.Join(dir, "http")
	if out, err := pull(dest, "demo", "--repo", repoURL, "--version", "0.1.0", "--verify", "--keyring", keyring); err != nil {
		t.Fatalf("helm pull: %v\n%s", err, out)
	}
	if b, err := os.ReadFile(filepath.Join(dest, "demo-0.1.0.tgz")); err != nil || !bytes.Equal(b, demo.TGZ) {
		t.Fatalf("pulled chart differs: %v", err)
	}

	ref := "oci://" + strings.TrimPrefix(srv.URL, "http://") + "/prod/" + ociHost + "/charts/demo"
	if out, err := pull(filepath.Join(dir, "oci-blocked"), ref, "--version", "0.1.0", "--plain-http"); err == nil {
		t.Fatalf("unapproved oci pull succeeded: %s", out)
	}
	_, err = e.adapter[blocked.Enforce].FetchUpstream(ctx, ociKey("0.1.0"))
	check(t, err)
	e.approve(ociKey("0.1.0"), "prod")
	dest = filepath.Join(dir, "oci")
	if out, err := pull(dest, ref, "--version", "0.1.0", "--plain-http"); err != nil {
		t.Fatalf("helm pull oci: %v\n%s", err, out)
	}
	if b, err := os.ReadFile(filepath.Join(dest, "demo-0.1.0.tgz")); err != nil || !bytes.Equal(b, demo.TGZ) {
		t.Fatalf("pulled oci chart differs: %v", err)
	}
}
