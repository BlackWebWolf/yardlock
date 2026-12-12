// Package blobgc deletes blobs that no live version references (the blob_gc job).
//
// Quarantine copies are kept while any referencing version is not rejected: approved versions keep
// theirs for re-scans and integrity checks, and revoked or expired ones for audit and re-requests.
// Approved copies are collected only when ApprovedRetention is set, once every referencing version
// is rejected, expired or revoked.
package blobgc

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/BlackWebWolf/yardlock/internal/blob"
	"github.com/BlackWebWolf/yardlock/internal/catalog"
	"github.com/BlackWebWolf/yardlock/internal/core"
)

const (
	Actor     = "system:blob-gc"
	Action    = "blob.gc"
	batchSize = 500
)

// Usage is the catalog read model; *catalog.Catalog implements it.
type Usage interface {
	DigestUsage(ctx context.Context, ds []core.Digest, dead []core.VersionState) (map[core.Digest]catalog.DigestUsage, error)
}

type Config struct {
	Catalog Usage
	Blobs   core.BlobStore
	Audit   core.AuditLog
	// Grace is the minimum age of a quarantine blob, and the minimum time since its last version was
	// rejected, before it is deleted.
	Grace time.Duration
	// ApprovedRetention > 0 also deletes approved copies after that long; 0 keeps them.
	ApprovedRetention time.Duration
	Now               func() time.Time
	Logger            *slog.Logger
	Registerer        prometheus.Registerer
}

type Collector struct {
	cfg    Config
	lister blob.Lister

	blobs, bytes, failures *prometheus.CounterVec
	lastRun                prometheus.Gauge
}

// ZoneResult counts one zone of a run.
type ZoneResult struct {
	Scanned int   `json:"scanned"`
	Deleted int   `json:"deleted"`
	Bytes   int64 `json:"bytes"`
	Failed  int   `json:"failed"`
}

type Result map[core.Zone]ZoneResult

func New(cfg Config) (*Collector, error) {
	l, ok := cfg.Blobs.(blob.Lister)
	if !ok {
		return nil, fmt.Errorf("%w: blob store %T cannot list blobs", core.ErrInvalid, cfg.Blobs)
	}
	if cfg.Grace <= 0 {
		return nil, fmt.Errorf("%w: blob gc grace period must be positive", core.ErrInvalid)
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	c := &Collector{
		cfg:    cfg,
		lister: l,
		blobs: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "yardlock_blob_gc_deleted_blobs_total", Help: "Blobs deleted by the blob_gc job.",
		}, []string{"zone"}),
		bytes: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "yardlock_blob_gc_reclaimed_bytes_total", Help: "Bytes of blobs deleted by the blob_gc job.",
		}, []string{"zone"}),
		failures: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "yardlock_blob_gc_delete_errors_total", Help: "Blob deletions that failed in the blob_gc job.",
		}, []string{"zone"}),
		lastRun: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "yardlock_blob_gc_last_success_timestamp_seconds", Help: "End of the last completed blob_gc run.",
		}),
	}
	if cfg.Registerer != nil {
		for _, m := range []prometheus.Collector{c.blobs, c.bytes, c.failures, c.lastRun} {
			if err := cfg.Registerer.Register(m); err != nil {
				return nil, err
			}
		}
	}
	return c, nil
}

// Handle is the River handler of core.JobBlobGC.
func (c *Collector) Handle(ctx context.Context, _ core.Job) error {
	_, err := c.Run(ctx)
	return err
}

// zoneSpec deletes blobs of zone older than keep whose referencing versions are all in dead for keep.
type zoneSpec struct {
	zone core.Zone
	keep time.Duration
	dead []core.VersionState
}

// Run collects each enabled zone and writes one audit event when anything was deleted or failed.
func (c *Collector) Run(ctx context.Context) (Result, error) {
	now := c.cfg.Now().UTC()
	res := Result{}
	zones := []zoneSpec{{core.ZoneQuarantine, c.cfg.Grace, []core.VersionState{core.StateRejected}}}
	if c.cfg.ApprovedRetention > 0 {
		zones = append(zones, zoneSpec{core.ZoneApproved, c.cfg.ApprovedRetention,
			[]core.VersionState{core.StateRejected, core.StateExpired, core.StateRevoked}})
	}
	var runErr error
	for _, z := range zones {
		r, err := c.zone(ctx, z.zone, now.Add(-z.keep), z.dead)
		res[z.zone] = r
		if err != nil {
			runErr = fmt.Errorf("blob gc %s: %w", z.zone, err)
			break
		}
	}
	if err := c.audit(ctx, now, res); err != nil {
		runErr = errors.Join(runErr, err)
	}
	if runErr == nil {
		c.lastRun.Set(float64(c.cfg.Now().Unix()))
	}
	return res, runErr
}

func (c *Collector) zone(ctx context.Context, z core.Zone, cutoff time.Time, dead []core.VersionState) (ZoneResult, error) {
	var r ZoneResult
	batch := make([]blob.Entry, 0, batchSize)
	flush := func() error {
		err := c.collect(ctx, z, cutoff, dead, batch, &r)
		batch = batch[:0]
		return err
	}
	err := c.lister.List(ctx, z, func(e blob.Entry) error {
		r.Scanned++
		if e.ModTime.After(cutoff) {
			return nil
		}
		if batch = append(batch, e); len(batch) == batchSize {
			return flush()
		}
		return nil
	})
	if err == nil {
		err = flush()
	}
	if r.Deleted > 0 || r.Failed > 0 {
		c.cfg.Logger.InfoContext(ctx, "blob gc", "zone", z, "deleted", r.Deleted, "bytes", r.Bytes, "failed", r.Failed)
	}
	return r, err
}

func (c *Collector) collect(ctx context.Context, z core.Zone, cutoff time.Time, dead []core.VersionState, batch []blob.Entry, r *ZoneResult) error {
	cands, err := c.unused(ctx, batch, cutoff, dead)
	if err != nil || len(cands) == 0 {
		return err
	}
	// Re-check right before deleting: a version may have pinned one of these since the first query.
	if cands, err = c.unused(ctx, cands, cutoff, dead); err != nil {
		return err
	}
	zl := string(z)
	for _, e := range cands {
		if err := c.cfg.Blobs.Delete(ctx, z, e.Digest); err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			r.Failed++
			c.failures.WithLabelValues(zl).Inc()
			c.cfg.Logger.WarnContext(ctx, "blob gc delete failed", "zone", z, "digest", e.Digest, "err", err)
			continue
		}
		r.Deleted++
		r.Bytes += e.Size
		c.blobs.WithLabelValues(zl).Inc()
		c.bytes.WithLabelValues(zl).Add(float64(e.Size))
	}
	return nil
}

func (c *Collector) unused(ctx context.Context, es []blob.Entry, cutoff time.Time, dead []core.VersionState) ([]blob.Entry, error) {
	ds := make([]core.Digest, len(es))
	for i, e := range es {
		ds[i] = e.Digest
	}
	usage, err := c.cfg.Catalog.DigestUsage(ctx, ds, dead)
	if err != nil {
		return nil, err
	}
	var out []blob.Entry
	for _, e := range es {
		if u, ok := usage[e.Digest]; ok && (u.Live || u.LastChange.After(cutoff)) {
			continue
		}
		out = append(out, e)
	}
	return out, nil
}

func (c *Collector) audit(ctx context.Context, at time.Time, res Result) error {
	data := map[string]any{"grace": c.cfg.Grace.String()}
	changed := false
	for z, r := range res {
		data[string(z)] = map[string]any{"scanned": r.Scanned, "deleted": r.Deleted, "bytes": r.Bytes, "failed": r.Failed}
		changed = changed || r.Deleted > 0 || r.Failed > 0
	}
	if !changed {
		return nil
	}
	if c.cfg.ApprovedRetention > 0 {
		data["approved_retention"] = c.cfg.ApprovedRetention.String()
	}
	_, err := c.cfg.Audit.Append(ctx, core.AuditEvent{At: at, Actor: Actor, Action: Action, Subject: "blobs", Data: data})
	if err != nil {
		return fmt.Errorf("audit blob gc: %w", err)
	}
	return nil
}
