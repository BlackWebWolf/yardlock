//go:build integration || e2e

package terraform_test

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/BlackWebWolf/yardlock/internal/blob/fs"
	"github.com/BlackWebWolf/yardlock/internal/catalog"
	"github.com/BlackWebWolf/yardlock/internal/core"
	"github.com/BlackWebWolf/yardlock/internal/formats/terraform"
	"github.com/BlackWebWolf/yardlock/internal/testutil"
)

var (
	ctx       = context.Background()
	reviewer  = core.Principal{Subject: "oidc:reviewer", Kind: core.PrincipalUser}
	requester = core.Principal{Subject: "oidc:requester", Kind: core.PrincipalUser}
	t0        = time.Date(2026, 12, 8, 10, 0, 0, 0, time.UTC)
)

type fixture struct {
	t     *testing.T
	pool  *pgxpool.Pool
	cat   *catalog.Catalog
	blobs *fs.Store
	feeds map[string]core.Feed
	now   time.Time
	ref   core.PackageRef
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	pool, err := pgxpool.New(ctx, testutil.StartPostgres(t))
	check(t, err)
	t.Cleanup(pool.Close)
	check(t, catalog.Migrate(ctx, pool))
	blobs, err := fs.New(t.TempDir())
	check(t, err)
	f := &fixture{t: t, pool: pool, blobs: blobs, now: t0, feeds: map[string]core.Feed{},
		ref: core.PackageRef{Format: core.FormatTerraform, Name: "hashicorp/fake"}}
	f.cat = catalog.New(pool, catalog.WithClock(func() time.Time { return f.now }))
	feeds, err := f.cat.ListFeeds(ctx)
	check(t, err)
	for _, fd := range feeds {
		f.feeds[fd.Name] = fd
	}
	_, err = f.cat.UpsertPackage(ctx, f.ref, "https://registry.terraform.io")
	check(t, err)
	return f
}

func check(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func makeZip(t *testing.T, version, marker string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, e := range []struct{ name, body string }{
		{"terraform-provider-fake_v" + version, "#!/bin/sh\n" + marker + "\n"},
		{"LICENSE", "MPL-2.0 " + marker},
	} {
		w, err := zw.CreateHeader(&zip.FileHeader{Name: e.name, Method: zip.Deflate})
		check(t, err)
		_, err = w.Write([]byte(e.body))
		check(t, err)
	}
	check(t, zw.Close())
	return buf.Bytes()
}

// seed stores and promotes one archive per platform; with feeds it also walks the version to approved in them.
func (f *fixture) seed(version string, platforms []string, feeds ...string) (core.Version, map[string][]byte) {
	t := f.t
	v, err := f.cat.DiscoverVersion(ctx, core.Version{Ref: f.ref, Name: version})
	check(t, err)
	zips := map[string][]byte{}
	var files []core.VersionFile
	for _, p := range platforms {
		z := makeZip(t, version, version+p)
		sum := sha256.Sum256(z)
		d := core.Digest("sha256:" + hex.EncodeToString(sum[:]))
		_, err := f.blobs.Put(ctx, d, bytes.NewReader(z))
		check(t, err)
		check(t, f.blobs.Promote(ctx, d))
		zips[p] = z
		files = append(files, core.VersionFile{VersionID: v.ID, Path: fmt.Sprintf("terraform-provider-fake_%s_%s.zip", version, p),
			Digest: d, Size: int64(len(z)), MediaType: "application/zip"})
	}
	check(t, f.cat.PutFiles(ctx, v.ID, files))
	if len(feeds) == 0 {
		return v, zips
	}
	return f.approve(v, feeds...), zips
}

// approve walks a discovered version to approved in feeds.
func (f *fixture) approve(v core.Version, feeds ...string) core.Version {
	t := f.t
	step := func(from, to core.VersionState) {
		var err error
		v, err = f.cat.Transition(ctx, core.TransitionInput{VersionID: v.ID, From: from, To: to, Actor: reviewer})
		check(t, err)
	}
	step(core.StateDiscovered, core.StateRequested)
	req, err := f.cat.CreateRequest(ctx, core.Request{Requester: requester, Feeds: feeds, Items: []core.RequestItem{{VersionID: v.ID}}})
	check(t, err)
	step(core.StateRequested, core.StateQuarantined)
	d, err := f.cat.RecordDecision(ctx, core.Decision{RequestItemID: req.Items[0].ID, VersionID: v.ID,
		Kind: core.DecisionApprove, Decider: reviewer, Feeds: feeds})
	check(t, err)
	step(core.StateQuarantined, core.StateApproved)
	for _, name := range feeds {
		check(t, f.cat.ApproveInFeed(ctx, core.FeedApproval{FeedID: f.feeds[name].ID, VersionID: v.ID, DecisionID: d.ID}))
	}
	return v
}

func (f *fixture) handler(baseURL string) http.Handler {
	return f.handlerWith(baseURL, f.blobs)
}

func (f *fixture) handlerWith(baseURL string, blobs core.BlobStore) http.Handler {
	a := terraform.New(terraform.Config{BaseURL: baseURL}, core.AdapterDeps{
		Catalog: f.cat, Blobs: blobs, Now: func() time.Time { return f.now }})
	r := chi.NewRouter()
	a.Mount(r)
	return r
}

func zh(b []byte) string {
	s := sha256.Sum256(b)
	return "zh:" + hex.EncodeToString(s[:])
}

const mirror = "/prod/terraform/providers/registry.terraform.io/hashicorp/fake/"

func get(t *testing.T, srv *httptest.Server, path string) (int, []byte, http.Header) {
	t.Helper()
	c := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := c.Get(srv.URL + path)
	check(t, err)
	defer func() { _ = resp.Body.Close() }()
	b, err := io.ReadAll(resp.Body)
	check(t, err)
	return resp.StatusCode, b, resp.Header
}
