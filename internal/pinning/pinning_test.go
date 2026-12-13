package pinning_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"
	"go.opentelemetry.io/otel/metric"

	blobfs "github.com/BlackWebWolf/yardlock/internal/blob/fs"
	"github.com/BlackWebWolf/yardlock/internal/core"
	"github.com/BlackWebWolf/yardlock/internal/pinning"
)

type fakeCatalog struct {
	core.Catalog
	mu    sync.Mutex
	v     core.Version
	files map[string]core.VersionFile
	// racing is pinned by "another process" just before PinDigest compares.
	racing core.Digest
	// hideFiles makes ListFiles empty, as if another process inserted the row after the check.
	hideFiles bool
	// otherDigests are pinned by other versions.
	otherDigests []core.Digest
	pinnedFrom   core.VersionFile
}

func (c *fakeCatalog) GetVersionByID(context.Context, core.ID) (core.Version, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.v, nil
}

func (c *fakeCatalog) ListFiles(context.Context, core.ID) ([]core.VersionFile, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	var out []core.VersionFile
	if c.hideFiles {
		return out, nil
	}
	for _, f := range c.files {
		out = append(out, f)
	}
	return out, nil
}

func (c *fakeCatalog) PinFile(_ context.Context, _ core.ID, f core.VersionFile) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.racing != "" {
		c.v.Digest = c.racing
	}
	if c.v.Digest != "" && c.v.Digest != f.Digest {
		return core.ErrDigestMismatch
	}
	c.v.Digest, c.v.Size = f.Digest, f.Size
	c.pinnedFrom = f
	return nil
}

func (c *fakeCatalog) DigestReferenced(_ context.Context, d core.Digest) (bool, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.v.Digest == d || slices.Contains(c.otherDigests, d) {
		return true, nil
	}
	for _, f := range c.files {
		if f.Digest == d {
			return true, nil
		}
	}
	return false, nil
}

func (c *fakeCatalog) PutFiles(_ context.Context, _ core.ID, fs []core.VersionFile) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, f := range fs {
		if have, ok := c.files[f.Path]; ok && have.Digest != f.Digest {
			return core.ErrDigestMismatch
		}
		c.files[f.Path] = f
	}
	return nil
}

type fakeAudit struct {
	core.AuditLog
	mu      sync.Mutex
	actions []string
	last    core.AuditEvent
}

func (a *fakeAudit) Append(_ context.Context, e core.AuditEvent) (core.AuditEvent, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.actions = append(a.actions, e.Action)
	a.last = e
	return e, nil
}

type fakeAlerter struct {
	mu sync.Mutex
	ms []pinning.Mismatch
}

func (a *fakeAlerter) Alert(_ context.Context, m pinning.Mismatch) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.ms = append(a.ms, m)
	return nil
}

func sum(b string) core.Digest {
	h := sha256.Sum256([]byte(b))
	return core.Digest("sha256:" + hex.EncodeToString(h[:]))
}

type env struct {
	f     *pinning.Fetcher
	cat   *fakeCatalog
	audit *fakeAudit
	alert *fakeAlerter
	blobs core.BlobStore
	body  atomic.Value
	hits  atomic.Int32
	url   string
}

func setup(t *testing.T, maxSize int64, meter ...metric.Meter) *env {
	t.Helper()
	e := &env{}
	e.body.Store("original bytes")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/gone" {
			http.NotFound(w, r)
			return
		}
		e.hits.Add(1)
		_, _ = w.Write([]byte(e.body.Load().(string)))
	}))
	t.Cleanup(srv.Close)
	blobs, err := blobfs.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	e.cat = &fakeCatalog{
		v:     core.Version{ID: 1, Name: "1.0.0", Ref: core.PackageRef{Format: core.FormatNPM, Name: "lodash"}},
		files: map[string]core.VersionFile{},
	}
	e.audit, e.alert, e.blobs, e.url = &fakeAudit{}, &fakeAlerter{}, blobs, srv.URL+"/f"
	cfg := pinning.Config{
		Catalog: e.cat, Blobs: blobs, Audit: e.audit, Alerter: e.alert,
		Registerer: prometheus.NewRegistry(), MaxSize: maxSize, HTTP: srv.Client(),
	}
	if len(meter) > 0 {
		cfg.Meter, cfg.Format = meter[0], "npm"
	}
	e.f, err = pinning.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func (e *env) req() pinning.Request {
	return pinning.Request{VersionID: 1, Path: "lodash-1.0.0.tgz", URL: e.url, Primary: true}
}

func TestFirstFetchPins(t *testing.T) {
	e := setup(t, 0)
	res, err := e.f.Fetch(context.Background(), e.req())
	if err != nil || !res.Pinned || res.Info.Digest != sum("original bytes") {
		t.Fatalf("res=%+v err=%v", res, err)
	}
	if e.cat.v.Digest != res.Info.Digest || e.cat.files["lodash-1.0.0.tgz"].Size != int64(len("original bytes")) {
		t.Fatalf("not pinned: %+v %+v", e.cat.v, e.cat.files)
	}
	if len(e.audit.actions) != 0 {
		t.Fatalf("fetcher duplicated the catalog's pin event: %v", e.audit.actions)
	}
	res, err = e.f.Fetch(context.Background(), e.req())
	if err != nil || res.Pinned || res.Info.Digest != sum("original bytes") {
		t.Fatalf("refetch res=%+v err=%v", res, err)
	}
	if n := e.hits.Load(); n != 1 {
		t.Fatalf("upstream downloads = %d, want 1: a stored pin must be reused", n)
	}
}

func TestTamperedRefetch(t *testing.T) {
	e := setup(t, 0)
	if _, err := e.f.Fetch(context.Background(), e.req()); err != nil {
		t.Fatal(err)
	}
	e.body.Store("tampered bytes!")
	// The stored blob is served while it exists; once it is gone the refetch must match the pin.
	if res, err := e.f.Fetch(context.Background(), e.req()); err != nil || res.Info.Digest != sum("original bytes") {
		t.Fatalf("refetch with blob stored: %+v %v", res, err)
	}
	if err := e.blobs.Delete(context.Background(), core.ZoneQuarantine, sum("original bytes")); err != nil {
		t.Fatal(err)
	}
	_, err := e.f.Fetch(context.Background(), e.req())
	if !errors.Is(err, core.ErrDigestMismatch) {
		t.Fatalf("err=%v", err)
	}
	if _, err := e.blobs.Stat(context.Background(), sum("tampered bytes!")); !errors.Is(err, core.ErrNotFound) {
		t.Fatalf("tampered blob stored: %v", err)
	}
	if e.cat.v.Digest != sum("original bytes") {
		t.Fatal("pin changed")
	}
	if len(e.alert.ms) != 1 {
		t.Fatalf("alerts %d", len(e.alert.ms))
	}
	m := e.alert.ms[0]
	if m.Expected != sum("original bytes") || m.Actual != sum("tampered bytes!") || m.Size != 15 || m.URL != e.url {
		t.Fatalf("mismatch %+v", m)
	}
	if e.audit.last.Action != "version.digest_mismatch" || e.audit.last.Data["expected"] == nil {
		t.Fatalf("audit %+v", e.audit.last)
	}
	if n := testutil.CollectAndCount(e.f.Collector()); n != 1 {
		t.Fatalf("metric series %d", n)
	}
}

func TestSizeLimit(t *testing.T) {
	e := setup(t, 5)
	if _, err := e.f.Fetch(context.Background(), e.req()); !errors.Is(err, pinning.ErrTooLarge) {
		t.Fatalf("err=%v", err)
	}
	if e.cat.v.Digest != "" || len(e.audit.actions) != 0 {
		t.Fatal("pinned oversize file")
	}
}

func TestUpstreamError(t *testing.T) {
	e := setup(t, 0)
	r := e.req()
	r.URL = strings.TrimSuffix(e.url, "/f") + "/gone"
	if _, err := e.f.Fetch(context.Background(), r); !errors.Is(err, core.ErrUpstream) {
		t.Fatalf("err=%v", err)
	}
}

func TestSecondaryFileAndVerifyServe(t *testing.T) {
	e := setup(t, 0)
	r := e.req()
	r.Primary = false
	if _, err := e.f.Fetch(context.Background(), r); err != nil {
		t.Fatal(err)
	}
	if e.cat.v.Digest != "" {
		t.Fatal("non-primary pinned version digest")
	}
	ctx := context.Background()
	if err := e.f.VerifyServe(ctx, 1, sum("original bytes")); err != nil {
		t.Fatal(err)
	}
	if err := e.f.VerifyServe(ctx, 1, sum("other")); !errors.Is(err, core.ErrDigestMismatch) {
		t.Fatalf("err=%v", err)
	}
	if err := e.f.VerifyServe(ctx, 1, ""); !errors.Is(err, core.ErrDigestMismatch) {
		t.Fatalf("empty digest err=%v", err)
	}
}

func TestVerifyServeUnpinned(t *testing.T) {
	e := setup(t, 0)
	if err := e.f.VerifyServe(context.Background(), 1, sum("x")); !errors.Is(err, core.ErrNotFound) {
		t.Fatalf("err=%v", err)
	}
}

func TestPinPassesPathAndURLToCatalog(t *testing.T) {
	e := setup(t, 0)
	r := e.req()
	if _, err := e.f.Fetch(context.Background(), r); err != nil {
		t.Fatal(err)
	}
	if e.cat.pinnedFrom.Path != r.Path || e.cat.pinnedFrom.URL != r.URL {
		t.Fatalf("pin source %+v", e.cat.pinnedFrom)
	}
	if f := e.cat.files[r.Path]; f.URL != r.URL {
		t.Fatalf("file %+v", f)
	}
	if len(e.audit.actions) != 0 {
		t.Fatalf("fetcher duplicated catalog audit events: %v", e.audit.actions)
	}
}

func TestRaceMismatchNotAuditedTwice(t *testing.T) {
	e := setup(t, 0)
	e.cat.racing = sum("other process bytes")
	_, err := e.f.Fetch(context.Background(), e.req())
	if !errors.Is(err, core.ErrDigestMismatch) {
		t.Fatalf("err=%v", err)
	}
	if len(e.audit.actions) != 0 {
		t.Fatalf("fetcher audited a mismatch the catalog records: %v", e.audit.actions)
	}
	if len(e.alert.ms) != 1 {
		t.Fatalf("alerts %d", len(e.alert.ms))
	}
}

func TestFilesMismatchAuditedByFetcher(t *testing.T) {
	e := setup(t, 0)
	r := e.req()
	r.Primary = false
	e.cat.files[r.Path] = core.VersionFile{Path: r.Path, Digest: sum("something else")}
	e.cat.hideFiles = true
	if _, err := e.f.Fetch(context.Background(), r); !errors.Is(err, core.ErrDigestMismatch) {
		t.Fatalf("err=%v", err)
	}
	if len(e.audit.actions) != 1 || e.audit.actions[0] != "version.digest_mismatch" {
		t.Fatalf("audit %v", e.audit.actions)
	}
}

func TestVerifyFailureLeavesNoPin(t *testing.T) {
	e := setup(t, 0)
	boom := errors.New("bad signature")
	_, err := e.f.Fetch(context.Background(), e.req(), pinning.WithVerify(func(io.Reader, int64) error { return boom }))
	if !errors.Is(err, boom) {
		t.Fatalf("err=%v", err)
	}
	if e.cat.v.Digest != "" || len(e.cat.files) != 0 || len(e.audit.actions) != 0 {
		t.Fatalf("state left behind: %+v %+v %v", e.cat.v, e.cat.files, e.audit.actions)
	}
	if err := e.f.VerifyServe(context.Background(), 1, sum("original bytes")); !errors.Is(err, core.ErrNotFound) {
		t.Fatalf("servable after failed verify: %v", err)
	}
	if _, err := e.blobs.Stat(context.Background(), sum("original bytes")); !errors.Is(err, core.ErrNotFound) {
		t.Fatalf("unverified blob kept: %v", err)
	}
}

func TestVerifyFailureKeepsBlobUsedElsewhere(t *testing.T) {
	e := setup(t, 0)
	d := sum("original bytes")
	e.cat.otherDigests = []core.Digest{d}
	boom := errors.New("bad signature")
	if _, err := e.f.Fetch(context.Background(), e.req(), pinning.WithVerify(func(io.Reader, int64) error { return boom })); !errors.Is(err, boom) {
		t.Fatalf("err=%v", err)
	}
	if _, err := e.blobs.Stat(context.Background(), d); err != nil {
		t.Fatalf("blob of another version deleted: %v", err)
	}
}

func TestVerifyReceivesBytesAndSize(t *testing.T) {
	e := setup(t, 0)
	var got string
	var size int64
	res, err := e.f.Fetch(context.Background(), e.req(), pinning.WithVerify(func(r io.Reader, n int64) error {
		b, err := io.ReadAll(r)
		got, size = string(b), n
		return err
	}))
	if err != nil || !res.Pinned || got != "original bytes" || size != int64(len(got)) {
		t.Fatalf("res=%+v err=%v got=%q size=%d", res, err, got, size)
	}
}

func TestExpectedDigestRecordsRealSize(t *testing.T) {
	e := setup(t, 0)
	r := e.req()
	r.Primary = false
	res, err := e.f.Fetch(context.Background(), r, pinning.WithExpected(sum("original bytes")))
	if err != nil || !res.Pinned {
		t.Fatalf("res=%+v err=%v", res, err)
	}
	if got := e.cat.files[r.Path].Size; got != int64(len("original bytes")) {
		t.Fatalf("size %d", got)
	}
}

func TestExpectedDigestMismatch(t *testing.T) {
	e := setup(t, 0)
	_, err := e.f.Fetch(context.Background(), e.req(), pinning.WithExpected(sum("other")))
	if !errors.Is(err, core.ErrDigestMismatch) {
		t.Fatalf("err=%v", err)
	}
	if e.cat.v.Digest != "" || len(e.cat.files) != 0 {
		t.Fatal("pinned despite expected mismatch")
	}
	if _, err := e.blobs.Stat(context.Background(), sum("original bytes")); !errors.Is(err, core.ErrNotFound) {
		t.Fatalf("blob stored: %v", err)
	}
}
