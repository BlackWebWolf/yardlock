//go:build integration

package pinning_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"sync"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/prometheus/client_golang/prometheus"

	"github.com/BlackWebWolf/yardlock/internal/audit"
	blobfs "github.com/BlackWebWolf/yardlock/internal/blob/fs"
	"github.com/BlackWebWolf/yardlock/internal/catalog"
	"github.com/BlackWebWolf/yardlock/internal/core"
	"github.com/BlackWebWolf/yardlock/internal/pinning"
	"github.com/BlackWebWolf/yardlock/internal/testutil"
	"github.com/BlackWebWolf/yardlock/internal/testutil/fakeupstream"
)

type itEnv struct {
	pool  *pgxpool.Pool
	cat   *catalog.Catalog
	log   *audit.Log
	blobs core.BlobStore
	up    *fakeupstream.Files
	alert *fakeAlerter
	vid   core.ID
	url   string
}

func newITEnv(t *testing.T) *itEnv {
	t.Helper()
	ctx := context.Background()
	pool, err := pgxpool.New(ctx, testutil.StartPostgres(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	if err := catalog.Migrate(ctx, pool); err != nil {
		t.Fatal(err)
	}
	cat := catalog.New(pool, catalog.WithAudit(audit.AppendTx))
	ref := core.PackageRef{Format: core.FormatRaw, Name: "example.test/tool"}
	if _, err := cat.UpsertPackage(ctx, ref, "https://example.test"); err != nil {
		t.Fatal(err)
	}
	v, err := cat.DiscoverVersion(ctx, core.Version{Ref: ref, Name: "1.0.0"})
	if err != nil {
		t.Fatal(err)
	}
	blobs, err := blobfs.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	up := fakeupstream.NewFiles(t)
	return &itEnv{pool: pool, cat: cat, log: audit.New(pool), blobs: blobs, up: up, alert: &fakeAlerter{},
		vid: v.ID, url: up.URL + "/" + fakeupstream.FileName}
}

func (e *itEnv) fetcher(t *testing.T) *pinning.Fetcher {
	t.Helper()
	return e.fetcherWith(t, nil)
}

func (e *itEnv) fetcherWith(t *testing.T, l pinning.Locker) *pinning.Fetcher {
	t.Helper()
	f, err := pinning.New(pinning.Config{
		Catalog: e.cat, Blobs: e.blobs, Audit: e.log, Alerter: e.alert, Registerer: prometheus.NewRegistry(),
		HTTP: e.up.Server.Client(), Locker: l,
	})
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func (e *itEnv) req() pinning.Request {
	return pinning.Request{VersionID: e.vid, Path: fakeupstream.FileName, URL: e.url, Primary: true}
}

func (e *itEnv) count(t *testing.T, action string) int {
	t.Helper()
	var n int
	if err := e.pool.QueryRow(context.Background(), `SELECT count(*) FROM audit_events WHERE action = $1`, action).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func TestIntegrationPinAndTamper(t *testing.T) {
	ctx := context.Background()
	e := newITEnv(t)
	f := e.fetcher(t)

	res, err := f.Fetch(ctx, e.req())
	if err != nil || !res.Pinned {
		t.Fatalf("first fetch: %+v %v", res, err)
	}
	pinned := res.Info.Digest
	v, err := e.cat.GetVersionByID(ctx, e.vid)
	if err != nil || v.Digest != pinned || v.Size != res.Info.Size {
		t.Fatalf("version %+v %v", v, err)
	}
	if e.count(t, "version.pin") != 1 || e.count(t, "version.pinned") != 0 || e.count(t, "version.files") != 1 {
		t.Fatalf("want one version.pin and one version.files, got pin=%d pinned=%d files=%d",
			e.count(t, "version.pin"), e.count(t, "version.pinned"), e.count(t, "version.files"))
	}
	var path, url string
	if err := e.pool.QueryRow(ctx, `SELECT data->>'path', data->>'url' FROM audit_events WHERE action = 'version.pin'`).
		Scan(&path, &url); err != nil || path != fakeupstream.FileName || url != e.url {
		t.Fatalf("version.pin data path=%q url=%q err=%v", path, url, err)
	}
	if files, err := e.cat.ListFiles(ctx, e.vid); err != nil || len(files) != 1 || files[0].URL != e.url {
		t.Fatalf("files %+v %v", files, err)
	}

	if res, err = f.Fetch(ctx, e.req()); err != nil || res.Pinned {
		t.Fatalf("identical refetch: %+v %v", res, err)
	}

	e.up.SetTampered(true)
	if res, err = f.Fetch(ctx, e.req()); err != nil || res.Info.Digest != pinned {
		t.Fatalf("refetch with blob stored: %+v %v", res, err)
	}
	if n := e.up.Downloads.Load(); n != 1 {
		t.Fatalf("upstream downloads = %d, want 1", n)
	}
	// Bytes are compared against the pin again once the stored blob is gone.
	if err := e.blobs.Delete(ctx, core.ZoneQuarantine, pinned); err != nil {
		t.Fatal(err)
	}
	_, err = f.Fetch(ctx, e.req())
	if !errors.Is(err, core.ErrDigestMismatch) {
		t.Fatalf("tampered refetch err=%v", err)
	}
	if e.count(t, "version.digest_mismatch") != 1 {
		t.Fatal("want one version.digest_mismatch event")
	}
	if err := e.log.Verify(ctx, 1, 0); err != nil {
		t.Fatalf("audit chain: %v", err)
	}
	if len(e.alert.ms) != 1 || e.alert.ms[0].Expected != pinned || e.alert.ms[0].Actual == pinned {
		t.Fatalf("alerts %+v", e.alert.ms)
	}
	v, _ = e.cat.GetVersionByID(ctx, e.vid)
	if v.Digest != pinned {
		t.Fatal("pin moved")
	}
	if _, err := e.blobs.Stat(ctx, e.alert.ms[0].Actual); !errors.Is(err, core.ErrNotFound) {
		t.Fatalf("tampered blob stored: %v", err)
	}
	if err := f.VerifyServe(ctx, e.vid, pinned); err != nil {
		t.Fatal(err)
	}
	if err := f.VerifyServe(ctx, e.vid, e.alert.ms[0].Actual); !errors.Is(err, core.ErrDigestMismatch) {
		t.Fatalf("VerifyServe tampered: %v", err)
	}
}

func TestIntegrationConcurrentFirstFetch(t *testing.T) {
	ctx := context.Background()
	e := newITEnv(t)
	const n = 6
	var wg sync.WaitGroup
	errs := make([]error, n)
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			// One fetcher each, so the in-process lock does not hide DB races.
			_, errs[i] = e.fetcher(t).Fetch(ctx, e.req())
		}()
	}
	wg.Wait()
	for _, err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	files, err := e.cat.ListFiles(ctx, e.vid)
	if err != nil || len(files) != 1 {
		t.Fatalf("files %v %v", files, err)
	}
	v, _ := e.cat.GetVersionByID(ctx, e.vid)
	if v.Digest != files[0].Digest || e.count(t, "version.pin") != 1 {
		t.Fatalf("pin %s files %s pin events %d", v.Digest, files[0].Digest, e.count(t, "version.pin"))
	}
	if err := e.log.Verify(ctx, 1, 0); err != nil {
		t.Fatal(err)
	}
}

func TestIntegrationVerifyFailureDeletesBlob(t *testing.T) {
	ctx := context.Background()
	e := newITEnv(t)
	boom := errors.New("bad signature")
	h := sha256.New()
	_, err := e.fetcher(t).Fetch(ctx, e.req(), pinning.WithVerify(func(r io.Reader, _ int64) error {
		_, _ = io.Copy(h, r)
		return boom
	}))
	if !errors.Is(err, boom) {
		t.Fatalf("err=%v", err)
	}
	d := core.Digest("sha256:" + hex.EncodeToString(h.Sum(nil)))
	if _, err := e.blobs.Stat(ctx, d); !errors.Is(err, core.ErrNotFound) {
		t.Fatalf("unverified blob kept: %v", err)
	}
	if _, err := e.fetcher(t).Fetch(ctx, e.req()); err != nil {
		t.Fatal(err)
	}
	// Pinned now: a later failed verify must not delete the referenced blob.
	if _, err := e.fetcher(t).Fetch(ctx, e.req(), pinning.WithVerify(func(io.Reader, int64) error { return boom })); !errors.Is(err, boom) {
		t.Fatalf("err=%v", err)
	}
	if _, err := e.blobs.Stat(ctx, d); err != nil {
		t.Fatalf("pinned blob deleted: %v", err)
	}
}

// Two replicas, each with its own lock pool, and 20 concurrent first requests download the file once.
func TestIntegrationFirstFetchSingleFlightAcrossReplicas(t *testing.T) {
	ctx := context.Background()
	e := newITEnv(t)
	replicas := make([]*pinning.Fetcher, 2)
	for i := range replicas {
		pool, err := pgxpool.NewWithConfig(ctx, e.pool.Config())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(pool.Close)
		replicas[i] = e.fetcherWith(t, pinning.PGLocker{Pool: pool})
	}
	const n = 20
	var wg sync.WaitGroup
	errs := make([]error, n)
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, errs[i] = replicas[i%2].Fetch(ctx, e.req())
		}()
	}
	wg.Wait()
	for _, err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	if got := e.up.Downloads.Load(); got != 1 {
		t.Fatalf("upstream downloads = %d, want 1", got)
	}
	if e.count(t, "version.pin") != 1 {
		t.Fatalf("pin events %d", e.count(t, "version.pin"))
	}
}
