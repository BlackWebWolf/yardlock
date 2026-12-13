// Package app is the composition root: it turns config.Config into running serve, migrate and worker roles.
package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	awss3 "github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/riverqueue/river"

	"github.com/BlackWebWolf/yardlock/internal/audit"
	"github.com/BlackWebWolf/yardlock/internal/blob"
	"github.com/BlackWebWolf/yardlock/internal/blob/fs"
	"github.com/BlackWebWolf/yardlock/internal/blob/s3"
	"github.com/BlackWebWolf/yardlock/internal/catalog"
	"github.com/BlackWebWolf/yardlock/internal/config"
	"github.com/BlackWebWolf/yardlock/internal/core"
	"github.com/BlackWebWolf/yardlock/internal/notify"
	"github.com/BlackWebWolf/yardlock/internal/provenance"
	"github.com/BlackWebWolf/yardlock/internal/queue"
	"github.com/BlackWebWolf/yardlock/internal/telemetry"
)

// ensureTelemetry returns p, or a Prometheus-only provider (no OTLP globals) for tests and embedders.
func ensureTelemetry(ctx context.Context, p *telemetry.Provider, role config.Role) (*telemetry.Provider, error) {
	if p != nil {
		return p, nil
	}
	return telemetry.Setup(ctx, telemetry.Options{Role: string(role)})
}

// Deps are the shared components every role builds from config.
type Deps struct {
	Config     config.Config
	Log        *slog.Logger
	Pool       *pgxpool.Pool
	Catalog    *catalog.Catalog
	Audit      *audit.Log
	Blobs      core.BlobStore
	Queue      core.Queue
	Notifier   *notify.Notifier
	Provenance *provenance.Store
	Now        func() time.Time
	// Telemetry owns the process metrics (Prometheus /metrics and OTLP push).
	Telemetry *telemetry.Provider

	serve     *serveMetrics
	decisions *decisionMetrics

	sinks []notify.SinkConfig
	def   *queue.Queue
	// lockPool holds the cross-replica first-fetch locks apart from Pool.
	lockPool *pgxpool.Pool
}

// Options are seams for tests and for later tasks.
type Options struct {
	// Workers, when set, makes the default-queue client process jobs (jobs role).
	Workers  *river.Workers
	Periodic []*river.PeriodicJob
	// Blobs overrides the configured blob store.
	Blobs core.BlobStore
	Now   func() time.Time
	// Telemetry is the process telemetry; nil = a Prometheus-only provider of this role.
	Telemetry *telemetry.Provider
}

func open(ctx context.Context, cfg config.Config, role config.Role, log *slog.Logger, o Options) (*Deps, error) {
	d := &Deps{Config: cfg, Log: log, Now: o.Now}
	if d.Now == nil {
		d.Now = time.Now
	}
	var err error
	if d.Telemetry, err = ensureTelemetry(ctx, o.Telemetry, role); err != nil {
		return nil, err
	}
	d.serve, d.decisions = newServeMetrics(d.meter()), newDecisionMetrics(d.meter(), d.Now)
	pool, err := openPool(ctx, cfg, role, log)
	if err != nil {
		return nil, err
	}
	d.Pool = pool
	lc := pool.Config()
	lc.MaxConns, lc.MinConns = fetchLockConns, 0
	if d.lockPool, err = pgxpool.NewWithConfig(ctx, lc); err != nil {
		pool.Close()
		return nil, fmt.Errorf("database: %w", err)
	}
	fail := func(err error) (*Deps, error) {
		d.Close()
		return nil, err
	}
	if err := errors.Join(telemetry.ObservePool(d.meter(), "main", pool), telemetry.ObservePool(d.meter(), "locks", d.lockPool)); err != nil {
		return fail(err)
	}
	qopts := []queue.Option{queue.WithMiddleware(queue.NewMiddleware(d.meter()))}
	if o.Workers != nil {
		qopts = append(qopts, queue.WithWorkers(o.Workers), queue.WithPeriodicJobs(o.Periodic...))
	}
	if d.def, err = queue.New(pool, qopts...); err != nil {
		return fail(err)
	}
	rq, err := newRoutedQueue(pool, d.def)
	if err != nil {
		return fail(err)
	}
	d.Queue = rq
	d.Catalog = catalog.New(pool, catalog.WithAudit(audit.AppendTx), catalog.WithQueue(rq), catalog.WithClock(d.Now), catalog.WithScanGate())
	rq.lanes = &scanLanes{minSize: cfg.ScanLargeMinSize, version: d.Catalog.GetVersionByID, files: d.Catalog.ListFiles}
	for _, f := range cfg.ScanLargeFormats {
		rq.lanes.formats = append(rq.lanes.formats, core.Format(f))
	}
	d.Audit = audit.New(pool)
	d.Blobs = o.Blobs
	if d.Blobs == nil {
		if d.Blobs, err = openBlobs(ctx, cfg); err != nil {
			return fail(err)
		}
	}
	d.Provenance = provenance.New(d.Catalog, d.Blobs)
	if d.sinks, err = loadSinks(cfg.NotifySinksFile); err != nil {
		return fail(err)
	}
	if d.Notifier, err = notify.New(notify.Config{Queue: rq, Sinks: d.sinks, BaseURL: cfg.PublicURL, Now: d.Now, Decisions: d.Catalog.ListDecisions}); err != nil {
		return fail(fmt.Errorf("notify: %w", err))
	}
	return d, nil
}

// fetchLockConns caps concurrent first fetches of distinct versions per process.
const fetchLockConns = 16

// Close releases the pools.
func (d *Deps) Close() {
	if d.lockPool != nil {
		d.lockPool.Close()
	}
	d.Pool.Close()
}

func openBlobs(ctx context.Context, cfg config.Config) (core.BlobStore, error) {
	switch cfg.BlobBackend {
	case "fs":
		return fs.New(cfg.BlobFSRoot)
	case "s3":
		client, err := newS3Client(ctx, cfg)
		if err != nil {
			return nil, err
		}
		return s3.New(client, cfg.S3Bucket), nil
	}
	return nil, fmt.Errorf("blob backend %q: must be s3 or fs", cfg.BlobBackend)
}

func newS3Client(ctx context.Context, cfg config.Config) (*awss3.Client, error) {
	ac, err := awsconfig.LoadDefaultConfig(ctx, awsconfig.WithRegion(cfg.S3Region))
	if err != nil {
		return nil, fmt.Errorf("aws config: %w", err)
	}
	return awss3.NewFromConfig(ac, func(o *awss3.Options) {
		if cfg.S3Endpoint != "" {
			o.BaseEndpoint = aws.String(cfg.S3Endpoint)
		}
		o.UsePathStyle = cfg.S3PathStyle
	}), nil
}

func loadSinks(path string) ([]notify.SinkConfig, error) {
	if path == "" {
		return nil, nil
	}
	var sinks []notify.SinkConfig
	if err := readJSON(path, &sinks); err != nil {
		return nil, fmt.Errorf("notify sinks: %w", err)
	}
	return sinks, nil
}

func readJSON(path string, v any) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(b, v); err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	return nil
}

func (d *Deps) readiness() map[string]func(context.Context) error {
	return map[string]func(context.Context) error{
		"database": func(ctx context.Context) error { return d.Pool.Ping(ctx) },
		"blobs":    func(ctx context.Context) error { return blob.Probe(ctx, d.Blobs) },
	}
}
