package app

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/riverqueue/river"
	"github.com/riverqueue/river/riverdriver/riverpgxv5"
	"github.com/riverqueue/river/rivertype"

	"github.com/BlackWebWolf/yardlock/internal/blob"
	"github.com/BlackWebWolf/yardlock/internal/catalog"
	"github.com/BlackWebWolf/yardlock/internal/config"
	"github.com/BlackWebWolf/yardlock/internal/core"
	"github.com/BlackWebWolf/yardlock/internal/procguard"
	"github.com/BlackWebWolf/yardlock/internal/provenance"
	"github.com/BlackWebWolf/yardlock/internal/queue"
	"github.com/BlackWebWolf/yardlock/internal/scan"
	"github.com/BlackWebWolf/yardlock/internal/scan/npmheur"
	"github.com/BlackWebWolf/yardlock/internal/telemetry"
)

// openPool connects with role's DSN. Gateway and jobs warn when they own the audit log (F14).
func openPool(ctx context.Context, cfg config.Config, role config.Role, log *slog.Logger) (*pgxpool.Pool, error) {
	pool, err := pgxpool.New(ctx, cfg.DSN(role))
	if err != nil {
		return nil, fmt.Errorf("database: %w", err)
	}
	if role == config.RoleServe || role == config.RoleJobs {
		if owns, err := catalog.OwnsAuditLog(ctx, pool); err == nil && owns {
			log.Warn("database role owns audit_events, so the append-only triggers do not bind it; "+
				"run with the restricted role from yardlock migrate", "role", role)
		}
	}
	return pool, nil
}

// managedRoles maps the configured role names to catalog.Roles. A role-specific DSN given to
// migrate must name that role; its password becomes the role's password.
func managedRoles(cfg config.Config) (catalog.Roles, error) {
	r := catalog.Roles{
		Gateway: cfg.DatabaseRoles.Gateway, Jobs: cfg.DatabaseRoles.Jobs,
		Scan: cfg.DatabaseRoles.Scan, Audit: cfg.DatabaseRoles.Audit,
		Passwords: map[string]string{},
	}
	var errs []error
	for _, x := range []struct{ env, dsn, name string }{
		{"GATEWAY", cfg.DatabaseDSNGateway, r.Gateway}, {"JOBS", cfg.DatabaseDSNJobs, r.Jobs},
		{"SCAN", cfg.DatabaseDSNScan, r.Scan}, {"AUDIT", cfg.DatabaseDSNAudit, r.Audit},
	} {
		if x.dsn == "" {
			continue
		}
		pc, err := pgconn.ParseConfig(x.dsn)
		if err != nil {
			// The parse error can echo the DSN, password included.
			errs = append(errs, fmt.Errorf("YARDLOCK_DATABASE_DSN_%s: not a valid DSN", x.env))
			continue
		}
		if pc.User != x.name {
			errs = append(errs, fmt.Errorf("YARDLOCK_DATABASE_DSN_%s connects as %q but YARDLOCK_DATABASE_ROLE_%s is %q",
				x.env, pc.User, x.env, x.name))
			continue
		}
		if pc.Password != "" {
			r.Passwords[x.name] = pc.Password
		}
	}
	return r, errors.Join(errs...)
}

// buildScan composes the scan worker from only what ADR 0006 allows it: the scan DB role (checked),
// quarantine reads, the scan key and its own River queue. No catalog, queue or notifier.
func (w *Worker) buildScan(ctx context.Context, cfg config.Config, log *slog.Logger, o Options, workers *river.Workers) error {
	if err := procguard.Protect(); err != nil {
		return err
	}
	if cfg.ScanKeyFromFile {
		log.Warn("YARDLOCK_SCAN_KEY_FILE leaves the scan key readable to every check this worker runs; pass it as YARDLOCK_SCAN_KEY")
	}
	key, err := scan.ParseKey(cfg.ScanKey)
	_ = os.Unsetenv("YARDLOCK_SCAN_KEY")
	if err != nil {
		return fmt.Errorf("scan key: %w", err)
	}
	pool, err := openPool(ctx, cfg, config.RoleScan, log)
	if err != nil {
		return err
	}
	d := &Deps{Config: cfg, Log: log, Pool: pool, Blobs: o.Blobs, Now: o.Now, Telemetry: o.Telemetry}
	if d.Now == nil {
		d.Now = time.Now
	}
	fail := func(err error) error {
		pool.Close()
		return err
	}
	if !cfg.ScanAllowPrivilegedDB {
		if err := catalog.CheckScanRole(ctx, pool); err != nil {
			return fail(err)
		}
	}
	if d.Blobs == nil {
		if d.Blobs, err = openBlobs(ctx, cfg); err != nil {
			return fail(err)
		}
	}
	d.Blobs = blob.QuarantineOnly(d.Blobs)
	w.Deps = d
	store := catalog.NewScanStore(pool)
	scanners, err := buildScanners(cfg, provenance.New(scanProvenance{store}, d.Blobs),
		npmheur.CatalogPrevious{Versions: store, Blobs: d.Blobs})
	if err != nil {
		return fail(err)
	}
	if err := telemetry.ObservePool(d.meter(), "main", pool); err != nil {
		return fail(err)
	}
	r := &scan.Runner{Source: store, Blobs: d.Blobs, Key: key, Scanners: scanners, Timeout: cfg.ScanTimeout, Log: log, Sink: store,
		Metrics: scan.NewMetrics(d.meter())}
	small, large := cfg.ScanLaneConcurrency()
	if err := queue.Register(workers, core.JobScan, scanSlots(cfg.ScanConcurrency, scanSlotWait, r.Handle)); err != nil {
		return fail(err)
	}
	client, err := river.NewClient(riverpgxv5.New(pool), &river.Config{
		MaxAttempts: queue.DefaultMaxAttempts, Workers: workers, JobTimeout: cfg.ScanTimeout + time.Minute,
		Queues:     map[string]river.QueueConfig{ScanQueue: {MaxWorkers: small}, ScanLargeQueue: {MaxWorkers: large}},
		Middleware: []rivertype.Middleware{queue.NewMiddleware(d.meter())},
		// Maintenance (cleaner, rescuer, scheduler) needs the whole river_job table; the jobs worker leads.
		LeaderElectionDisabled: true,
	})
	if err != nil {
		return fail(fmt.Errorf("river scan worker: %w", err))
	}
	w.start, w.stop = client.Start, client.Stop
	log.Info("scan worker ready", "key_id", scan.KeyID(key.Public().(ed25519.PublicKey)), "scanners", cfg.Scanners,
		"concurrency", small, "large_concurrency", large)
	return nil
}

// scanSlotWait bounds how long a scan waits for a slot before going back to its queue; it stays below the
// minute of slack the River job timeout leaves on top of YARDLOCK_SCAN_TIMEOUT.
const scanSlotWait = 45 * time.Second

// scanSlots caps the scans running at once across both lanes at n. It only binds when the lanes add up to
// more than n (YARDLOCK_SCAN_CONCURRENCY=1): a waiting scan takes the next free slot, in arrival order, or
// is snoozed (no attempt used) after wait.
func scanSlots(n int, wait time.Duration, h queue.Handler) queue.Handler {
	slots := make(chan struct{}, n)
	return func(ctx context.Context, j core.Job) error {
		t := time.NewTimer(wait)
		defer t.Stop()
		select {
		case slots <- struct{}{}:
		case <-t.C:
			return river.JobSnooze(0)
		case <-ctx.Done():
			return ctx.Err()
		}
		defer func() { <-slots }()
		return h(ctx, j)
	}
}

// scanProvenance gives provenance.Store read access only; the scan role cannot record material.
type scanProvenance struct{ *catalog.ScanStore }

func (scanProvenance) PutProvenance(context.Context, core.ID, []core.Provenance) error {
	return fmt.Errorf("%w: the scan worker does not record provenance", core.ErrInvalid)
}

const (
	scanFailurePoll = 30 * time.Second
	scanPollBatch   = 100
)

// notifyScanFailures announces error/fail verdicts stored by the scan workers, which cannot enqueue
// notifications themselves (F04).
func (w *Worker) notifyScanFailures(ctx context.Context) {
	w.pollScanRuns(ctx, "scan failure notifications", scanFailurePoll, func(ctx context.Context) (int, error) {
		return w.Catalog.NotifyScanFailures(ctx, scanPollBatch, w.Notifier.ScanFailed)
	})
}

// enqueueEvaluations queues evaluate for request items whose version got a new verdict; the scan
// role cannot write the default queue (B1).
func (w *Worker) enqueueEvaluations(ctx context.Context) {
	w.pollScanRuns(ctx, "evaluation enqueue", w.Config.EvaluatePollInterval, func(ctx context.Context) (int, error) {
		return w.Catalog.EnqueueEvaluations(ctx, scanPollBatch, func(ctx context.Context, tx pgx.Tx, it core.RequestItem) error {
			return w.Queue.EnqueueTx(ctx, tx, core.Job{Kind: core.JobEvaluate, VersionID: it.VersionID, RequestItemID: it.ID},
				core.EnqueueOpts{UniqueKey: fmt.Sprintf("evaluate:%d", it.ID)})
		})
	})
}

// pollScanRuns runs fn every interval, and again at once while it returns full batches.
func (w *Worker) pollScanRuns(ctx context.Context, what string, every time.Duration, fn func(context.Context) (int, error)) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		for {
			n, err := fn(ctx)
			if err != nil && ctx.Err() == nil {
				w.Log.ErrorContext(ctx, what, "err", err)
			}
			if err != nil || n < scanPollBatch {
				break
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}
