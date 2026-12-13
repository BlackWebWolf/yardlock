// Package pinning ingests upstream files into quarantine and enforces that a
// version's bytes never change once its digest is pinned.
package pinning

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"log/slog"
	"net/http"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"go.opentelemetry.io/otel/metric"

	"github.com/BlackWebWolf/yardlock/internal/core"
	"github.com/BlackWebWolf/yardlock/internal/upstreamhttp"
)

const (
	actor          = "system:gateway"
	DefaultMaxSize = int64(4 << 30)
)

var ErrTooLarge = errors.New("upstream file exceeds size limit")

// Mismatch describes upstream bytes that differ from the pinned digest.
type Mismatch struct {
	Format    core.Format
	Subject   string
	VersionID core.ID
	Path      string
	URL       string
	Expected  core.Digest
	Actual    core.Digest
	Size      int64
}

type Alerter interface {
	Alert(ctx context.Context, m Mismatch) error
}

type Config struct {
	Catalog core.Catalog
	Blobs   core.BlobStore
	Audit   core.AuditLog
	Alerter Alerter
	HTTP    *http.Client
	// Registerer receives yardlock_digest_mismatch_total; nil leaves it unregistered.
	Registerer prometheus.Registerer
	MaxSize    int64 // 0 = DefaultMaxSize
	Now        func() time.Time
	// Locker serialises fetches of one version across replicas; nil serialises within this process only.
	Locker Locker
	// Meter, when set, records upstream fetch time and bytes, labelled with Format.
	Meter  metric.Meter
	Format string
}

// Locker takes a lock shared by every replica (PGLocker does).
type Locker interface {
	Lock(ctx context.Context, key string) (unlock func(), err error)
}

// Request is one upstream file of a version. Primary files also pin versions.digest.
type Request struct {
	VersionID core.ID
	Path      string
	URL       string
	MediaType string
	Primary   bool
	Header    http.Header
}

type Result struct {
	Info core.BlobInfo
	// Pinned is true when this call pinned the file; false when it matched an existing pin.
	Pinned bool
}

// VerifyFunc checks the downloaded bytes, re-read from quarantine, before anything is pinned.
type VerifyFunc func(r io.Reader, size int64) error

// Option tunes one Fetch call.
type Option func(*options)

type options struct {
	verify   VerifyFunc
	expected core.Digest
}

// WithVerify runs fn on the quarantined bytes before the pin is written. A
// failure leaves no pin and no files row, and deletes the quarantine blob unless another version uses it.
func WithVerify(fn VerifyFunc) Option { return func(o *options) { o.verify = fn } }

// WithExpected supplies a digest known in advance (e.g. a publisher checksum).
// An existing pin takes precedence in the store; bytes differing from d are a mismatch.
func WithExpected(d core.Digest) Option { return func(o *options) { o.expected = d } }

type Fetcher struct {
	cfg      Config
	mismatch *prometheus.CounterVec
	locks    keyedMutex
	metrics  *fetchMetrics
}

func New(cfg Config) (*Fetcher, error) {
	if cfg.HTTP == nil {
		cfg.HTTP = upstreamhttp.Default()
	}
	if cfg.MaxSize <= 0 {
		cfg.MaxSize = DefaultMaxSize
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	f := &Fetcher{cfg: cfg, mismatch: prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "yardlock_digest_mismatch_total",
		Help: "Upstream files whose bytes differ from the pinned digest.",
	}, []string{"format"})}
	if cfg.Registerer != nil {
		if err := cfg.Registerer.Register(f.mismatch); err != nil {
			return nil, err
		}
	}
	if cfg.Meter != nil {
		f.metrics = newFetchMetrics(cfg.Meter, cfg.Format)
	}
	return f, nil
}

// Collector exposes the mismatch counter for registries the caller manages.
func (f *Fetcher) Collector() prometheus.Collector { return f.mismatch }

func subject(v core.Version) string { return "version:" + v.Ref.String() + "@" + v.Name }

// Fetch streams the upstream file into quarantine, pinning its digest on first
// sight and returning ErrDigestMismatch on any later difference.
func (f *Fetcher) Fetch(ctx context.Context, req Request, opts ...Option) (_ Result, err error) {
	var tee *teeHash
	defer f.metrics.start(ctx)(&tee, &err)
	var o options
	for _, opt := range opts {
		opt(&o)
	}
	if req.Path == "" || req.URL == "" {
		return Result{}, fmt.Errorf("%w: path and url required", core.ErrInvalid)
	}
	unlock := f.locks.lock(req.VersionID)
	defer unlock()
	if f.cfg.Locker != nil {
		release, err := f.cfg.Locker.Lock(ctx, fmt.Sprintf("yardlock.pin:%d", req.VersionID))
		if err != nil {
			return Result{}, fmt.Errorf("pin lock: %w", err)
		}
		defer release()
	}

	v, err := f.cfg.Catalog.GetVersionByID(ctx, req.VersionID)
	if err != nil {
		return Result{}, err
	}
	pinned, err := f.pinned(ctx, req)
	if err != nil {
		return Result{}, err
	}
	if pinned != "" {
		// Pinned bytes already stored are reused: a waiter must not download them again.
		if res, ok, err := f.reuse(ctx, v, req, pinned, o); ok || err != nil {
			return res, err
		}
	}

	body, err := f.open(ctx, req)
	if err != nil {
		return Result{}, err
	}
	defer func() { _ = body.Close() }()
	tee = &teeHash{r: io.LimitReader(body, f.cfg.MaxSize+1), h: sha256.New(), max: f.cfg.MaxSize}

	want := pinned
	if want == "" {
		want = o.expected
	}
	info, err := f.cfg.Blobs.Put(ctx, want, tee)
	if tee.over {
		return Result{}, ErrTooLarge
	}
	if errors.Is(err, core.ErrDigestMismatch) && want != "" {
		return Result{}, f.reject(ctx, v, req, want, tee.digest(), tee.n, true)
	}
	if err != nil {
		return Result{}, err
	}
	if info.Digest != tee.digest() {
		return Result{}, fmt.Errorf("blob store digest %s != streamed %s", info.Digest, tee.digest())
	}
	if o.expected != "" && info.Digest != o.expected {
		return Result{}, f.reject(ctx, v, req, o.expected, info.Digest, info.Size, true)
	}
	if o.verify != nil {
		if err := f.verify(ctx, info, o.verify); err != nil {
			if pinned == "" {
				f.discard(ctx, info.Digest)
			}
			return Result{}, err
		}
	}
	if pinned != "" {
		return Result{Info: info}, nil
	}

	won, err := f.pin(ctx, v, req, info)
	var cm *catalogMismatch
	if errors.As(err, &cm) || errors.Is(err, core.ErrDigestMismatch) {
		// Another process pinned first; re-check against its pin.
		other, perr := f.pinned(ctx, req)
		if perr != nil {
			return Result{}, perr
		}
		if other == info.Digest {
			return Result{Info: info}, nil
		}
		return Result{}, f.reject(ctx, v, req, other, info.Digest, info.Size, cm == nil)
	}
	if err != nil {
		return Result{}, err
	}
	return Result{Info: info, Pinned: won}, nil
}

// reuse returns the stored blob of an existing pin; ok is false when the blob is gone and must be fetched again.
func (f *Fetcher) reuse(ctx context.Context, v core.Version, req Request, pinned core.Digest, o options) (Result, bool, error) {
	info, err := f.cfg.Blobs.Stat(ctx, pinned)
	if errors.Is(err, core.ErrNotFound) {
		return Result{}, false, nil
	}
	if err != nil {
		return Result{}, true, err
	}
	if o.expected != "" && o.expected != pinned {
		return Result{}, true, f.reject(ctx, v, req, o.expected, pinned, info.Size, true)
	}
	if o.verify != nil {
		if err := f.verify(ctx, info, o.verify); err != nil {
			return Result{}, true, err
		}
	}
	return Result{Info: info}, true, nil
}

func (f *Fetcher) verify(ctx context.Context, info core.BlobInfo, fn VerifyFunc) error {
	zone := info.Zone
	if zone == "" {
		zone = core.ZoneQuarantine
	}
	rc, _, err := f.cfg.Blobs.Get(ctx, zone, info.Digest)
	if err != nil {
		return err
	}
	defer func() { _ = rc.Close() }()
	return fn(rc, info.Size)
}

// discard deletes the quarantine copy unless some version pins the same bytes.
func (f *Fetcher) discard(ctx context.Context, d core.Digest) {
	used, err := f.cfg.Catalog.DigestReferenced(ctx, d)
	if err != nil || used {
		return
	}
	if err := f.cfg.Blobs.Delete(ctx, core.ZoneQuarantine, d); err != nil {
		slog.WarnContext(ctx, "delete unverified quarantine blob failed", "digest", d, "err", err)
	}
}

// catalogMismatch marks a mismatch whose audit event the catalog already wrote.
type catalogMismatch struct{ err error }

func (e *catalogMismatch) Error() string { return e.err.Error() }
func (e *catalogMismatch) Unwrap() error { return e.err }

func (f *Fetcher) pinned(ctx context.Context, req Request) (core.Digest, error) {
	files, err := f.cfg.Catalog.ListFiles(ctx, req.VersionID)
	if err != nil {
		return "", err
	}
	for _, vf := range files {
		if vf.Path == req.Path {
			return vf.Digest, nil
		}
	}
	if req.Primary {
		cur, err := f.cfg.Catalog.GetVersionByID(ctx, req.VersionID)
		if err != nil {
			return "", err
		}
		return cur.Digest, nil
	}
	return "", nil
}

func (f *Fetcher) pin(ctx context.Context, v core.Version, req Request, info core.BlobInfo) (bool, error) {
	file := core.VersionFile{
		VersionID: v.ID, Path: req.Path, Digest: info.Digest, Size: info.Size, MediaType: req.MediaType, URL: req.URL,
	}
	if req.Primary {
		if err := f.cfg.Catalog.PinFile(ctx, v.ID, file); err != nil {
			if errors.Is(err, core.ErrDigestMismatch) {
				return false, &catalogMismatch{err}
			}
			return false, err
		}
	}
	// version.pin and version.files are recorded by the catalog in the same transactions.
	if err := f.cfg.Catalog.PutFiles(ctx, v.ID, []core.VersionFile{file}); err != nil {
		return false, err
	}
	return true, nil
}

func (f *Fetcher) open(ctx context.Context, req Request) (io.ReadCloser, error) {
	hr, err := http.NewRequestWithContext(ctx, http.MethodGet, req.URL, nil)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", core.ErrInvalid, err)
	}
	for k, vs := range req.Header {
		hr.Header[k] = vs
	}
	resp, err := f.cfg.HTTP.Do(hr)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", core.ErrUpstream, err)
	}
	if resp.StatusCode != http.StatusOK {
		_ = resp.Body.Close()
		return nil, fmt.Errorf("%w: GET %s: %s", core.ErrUpstream, req.URL, resp.Status)
	}
	return resp.Body, nil
}

func (f *Fetcher) reject(ctx context.Context, v core.Version, req Request, expected, actual core.Digest, size int64, record bool) error {
	m := Mismatch{
		Format: v.Ref.Format, Subject: subject(v), VersionID: v.ID, Path: req.Path, URL: req.URL,
		Expected: expected, Actual: actual, Size: size,
	}
	f.mismatch.WithLabelValues(string(m.Format)).Inc()
	if record {
		_, aerr := f.cfg.Audit.Append(ctx, core.AuditEvent{
			At: f.cfg.Now(), Actor: actor, Action: "version.digest_mismatch", Subject: m.Subject,
			Data: map[string]any{
				"path": m.Path, "url": m.URL, "expected": string(expected), "actual": string(actual), "size": size,
			},
		})
		if aerr != nil {
			slog.ErrorContext(ctx, "audit digest mismatch failed", "subject", m.Subject, "err", aerr)
		}
	}
	if f.cfg.Alerter != nil {
		if err := f.cfg.Alerter.Alert(ctx, m); err != nil {
			slog.ErrorContext(ctx, "digest mismatch alert failed", "subject", m.Subject, "err", err)
		}
	}
	return fmt.Errorf("%w: %s %s: pinned %s, upstream %s", core.ErrDigestMismatch, m.Subject, m.Path, expected, actual)
}

// VerifyServe refuses any digest that is not pinned for the version.
func (f *Fetcher) VerifyServe(ctx context.Context, versionID core.ID, d core.Digest) error {
	v, err := f.cfg.Catalog.GetVersionByID(ctx, versionID)
	if err != nil {
		return err
	}
	files, err := f.cfg.Catalog.ListFiles(ctx, versionID)
	if err != nil {
		return err
	}
	if v.Digest == "" && len(files) == 0 {
		return fmt.Errorf("%w: no digest pinned for %s", core.ErrNotFound, subject(v))
	}
	if d != "" && d == v.Digest {
		return nil
	}
	for _, vf := range files {
		if d != "" && d == vf.Digest {
			return nil
		}
	}
	return fmt.Errorf("%w: %s is not pinned for %s", core.ErrDigestMismatch, d, subject(v))
}

type teeHash struct {
	r    io.Reader
	h    hash.Hash
	n    int64
	max  int64
	over bool
}

func (t *teeHash) Read(p []byte) (int, error) {
	n, err := t.r.Read(p)
	if n > 0 {
		if t.n+int64(n) > t.max {
			t.over = true
			return 0, ErrTooLarge
		}
		t.h.Write(p[:n])
		t.n += int64(n)
	}
	return n, err
}

func (t *teeHash) digest() core.Digest {
	return core.Digest("sha256:" + hex.EncodeToString(t.h.Sum(nil)))
}

// keyedMutex serialises fetches of one version inside this process.
type keyedMutex struct {
	mu sync.Mutex
	m  map[core.ID]*entry
}

type entry struct {
	mu   sync.Mutex
	refs int
}

func (k *keyedMutex) lock(id core.ID) func() {
	k.mu.Lock()
	if k.m == nil {
		k.m = map[core.ID]*entry{}
	}
	e := k.m[id]
	if e == nil {
		e = &entry{}
		k.m[id] = e
	}
	e.refs++
	k.mu.Unlock()
	e.mu.Lock()
	return func() {
		e.mu.Unlock()
		k.mu.Lock()
		if e.refs--; e.refs == 0 {
			delete(k.m, id)
		}
		k.mu.Unlock()
	}
}
