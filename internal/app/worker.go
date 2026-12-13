package app

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/riverqueue/river"

	"github.com/BlackWebWolf/yardlock/internal/approval"
	"github.com/BlackWebWolf/yardlock/internal/blobgc"
	"github.com/BlackWebWolf/yardlock/internal/catalog"
	"github.com/BlackWebWolf/yardlock/internal/check"
	"github.com/BlackWebWolf/yardlock/internal/config"
	"github.com/BlackWebWolf/yardlock/internal/core"
	"github.com/BlackWebWolf/yardlock/internal/notify"
	"github.com/BlackWebWolf/yardlock/internal/queue"
	"github.com/BlackWebWolf/yardlock/internal/scan/integrity"
	"github.com/BlackWebWolf/yardlock/internal/scan/npmheur"
	"github.com/BlackWebWolf/yardlock/internal/schedule"
	"github.com/BlackWebWolf/yardlock/internal/telemetry"
)

// Migrate applies the catalog and River migrations as the owner role, then creates and grants the
// restricted runtime roles (unless YARDLOCK_DATABASE_MANAGE_ROLES=false); all steps are idempotent.
func Migrate(ctx context.Context, cfg config.Config) error {
	if err := cfg.Require(config.RoleMigrate); err != nil {
		return err
	}
	pool, err := pgxpool.New(ctx, cfg.DSN(config.RoleMigrate))
	if err != nil {
		return fmt.Errorf("database: %w", err)
	}
	defer pool.Close()
	if err := catalog.Migrate(ctx, pool); err != nil {
		return err
	}
	if err := queue.Migrate(ctx, pool); err != nil {
		return err
	}
	if !cfg.DatabaseManageRoles {
		return nil
	}
	roles, err := managedRoles(cfg)
	if err != nil {
		return err
	}
	return catalog.EnsureRoles(ctx, pool, roles)
}

// WorkerOptions are the worker-role seams.
type WorkerOptions struct {
	Options
	// RegisterJobs adds River workers for further default-queue kinds in the jobs role; fetch and evaluate are built in.
	RegisterJobs func(w *river.Workers, d *Deps, a Adapters) error
}

// Worker is a wired `yardlock worker --role=...` process.
type Worker struct {
	*Deps
	Role     config.Role
	Adapters Adapters
	reg      *prometheus.Registry
	tel      *telemetry.Provider
	start    func(context.Context) error
	stop     func(context.Context) error
	cancel   context.CancelFunc
	bg       func(context.Context) error
}

func NewWorker(ctx context.Context, cfg config.Config, log *slog.Logger, role config.Role, o WorkerOptions) (*Worker, error) {
	if role != config.RoleScan && role != config.RoleJobs {
		return nil, fmt.Errorf("worker role must be scan or jobs, got %q", role)
	}
	if err := cfg.Require(role); err != nil {
		return nil, err
	}
	tel, err := ensureTelemetry(ctx, o.Telemetry, role)
	if err != nil {
		return nil, err
	}
	o.Telemetry = tel
	w := &Worker{Role: role, reg: tel.Registry, tel: tel}
	workers := river.NewWorkers()
	if role == config.RoleScan {
		if err := w.buildScan(ctx, cfg, log, o.Options, workers); err != nil {
			return nil, err
		}
		return w, nil
	}
	if role == config.RoleJobs {
		o.Workers = workers
		pc := schedule.PeriodicConfig{ExpireEvery: cfg.ExpireEvery, PromoteEvery: cfg.PromoteEvery, RecheckHour: cfg.RecheckHour,
			RecheckInterval: cfg.RecheckInterval}
		if cfg.RenewalWindow > 0 {
			pc.RenewEvery = cfg.RenewalEvery
		}
		if cfg.BlobGC {
			pc.BlobGCEvery = cfg.BlobGCEvery
		}
		o.Periodic = schedule.PeriodicJobs(pc)
	}
	d, err := open(ctx, cfg, role, log, o.Options)
	if err != nil {
		return nil, err
	}
	w.Deps = d
	if err = w.buildJobs(workers, o); err != nil {
		d.Close()
		return nil, err
	}
	return w, nil
}

// buildScanners constructs the configured checks from the registry.
func buildScanners(cfg config.Config, src integrity.Source, prev npmheur.PreviousLoader) ([]core.Scanner, error) {
	d := check.Deps{Setting: cfg.Setting, Getenv: os.Getenv}
	if src != nil {
		d.Provenance = src
	}
	if prev != nil {
		d.Previous = prev
	}
	return cfg.Registry().Build(cfg.Scanners, d)
}

func (w *Worker) buildJobs(workers *river.Workers, o WorkerOptions) error {
	pol, err := openPolicy(w.Deps)
	if err != nil {
		return err
	}
	if w.Adapters, err = w.buildAdapters(w.reg, nil, nil); err != nil {
		return err
	}
	trusted, err := trustedKeys(w.Config.ScanTrustedKeys)
	if err != nil {
		return err
	}
	s := &schedule.Scheduler{Catalog: w.Catalog, Policy: pol, Queue: w.Queue, Now: w.Now, Logger: w.Log,
		VerifyScan: verifier(trusted), Renewals: w.Catalog, RenewalWindow: w.Config.RenewalWindow, Hooks: w.Notifier,
		RecheckHour: w.Config.RecheckHour, RecheckInterval: w.Config.RecheckInterval}
	ps := *s
	ps.Catalog = approval.GatedCatalog{Catalog: w.Catalog, Promotions: w.promotions(pol, trusted)}
	deliver, err := notify.NewDeliverer(w.sinks, notify.DelivererOptions{Logger: w.Log, Now: w.Now})
	if err != nil {
		return fmt.Errorf("notify: %w", err)
	}
	promoter := &approval.Promoter{Store: w.Catalog, Blobs: w.Blobs, Log: w.Log}
	gc, err := w.blobGC()
	if err != nil {
		return err
	}
	handlers := []struct {
		kind core.JobKind
		h    queue.Handler
	}{
		{core.JobRecheckHold, s.HandleHold},
		{core.JobExpire, func(ctx context.Context, _ core.Job) error { return w.expire(ctx, s) }},
		{core.JobFeedPromote, func(ctx context.Context, _ core.Job) error { return ps.PromoteDue(ctx) }},
		{core.JobAdvisoryRecheck, func(ctx context.Context, _ core.Job) error { return w.recheck(ctx, s) }},
		{core.JobNotify, deliver.Handle},
		{core.JobPromote, promoter.Handle},
		{core.JobBlobGC, gc},
		{core.JobRenewal, func(ctx context.Context, _ core.Job) error { return s.Renew(ctx) }},
	}
	for _, x := range handlers {
		if err := queue.Register(workers, x.kind, x.h); err != nil {
			return err
		}
	}
	if err := errors.Join(observeState(w.meter(), w.Catalog), queue.ObserveBacklog(w.meter(), w.Pool, stateCacheFor)); err != nil {
		return fmt.Errorf("telemetry: %w", err)
	}
	pl, err := w.newPipeline(pol, w.Adapters)
	if err != nil {
		return err
	}
	if err := pl.Register(workers); err != nil {
		return err
	}
	if o.RegisterJobs != nil {
		if err := o.RegisterJobs(workers, w.Deps, w.Adapters); err != nil {
			return err
		}
	}
	rq := w.Queue.(*routedQueue)
	w.start, w.stop = rq.def.Start, rq.def.Stop
	w.bg = func(ctx context.Context) error {
		go w.pollScanRuns(ctx, "revoked item sweep", revokedSweepEvery, pl.SweepRevoked)
		go w.notifyScanFailures(ctx)
		go w.enqueueEvaluations(ctx)
		go w.sweepSessions(ctx)
		w.monitorLoops(ctx, verifier(trusted))
		return pol.Run(ctx)
	}
	w.Log.Info("jobs worker ready")
	return nil
}

// blobGC is registered even when disabled, so a blob_gc job left from an enabled run is a no-op.
func (w *Worker) blobGC() (queue.Handler, error) {
	cfg := w.Config
	if !cfg.BlobGC {
		return func(context.Context, core.Job) error { return nil }, nil
	}
	c, err := blobgc.New(blobgc.Config{
		Catalog: w.Catalog, Blobs: w.Blobs, Audit: w.Audit, Grace: cfg.BlobGCGrace,
		ApprovedRetention: cfg.BlobGCRetention, Now: w.Now, Logger: w.Log, Registerer: w.reg,
	})
	if err != nil {
		return nil, fmt.Errorf("blob gc: %w", err)
	}
	return c.Handle, nil
}

func (w *Worker) expire(ctx context.Context, s *schedule.Scheduler) error {
	ids, err := s.Expire(ctx)
	if err != nil {
		return err
	}
	for _, id := range ids {
		n := core.Notification{Kind: core.NotifyApprovalExpired, Subject: "Approval expired", VersionID: id}
		if v, err := w.Catalog.GetVersionByID(ctx, id); err == nil {
			n.Subject = "Approval expired: " + v.Ref.String() + "@" + v.Name
		}
		if err := w.Notifier.Notify(ctx, n); err != nil {
			w.Log.ErrorContext(ctx, "expiry notification", "version", id, "err", err)
		}
	}
	return nil
}

// recheck runs the advisory re-scan, then announces versions that entered the expiry window since the previous
// re-scan, so each version is announced once.
func (w *Worker) recheck(ctx context.Context, s *schedule.Scheduler) error {
	if err := s.RecheckAll(ctx); err != nil {
		return err
	}
	now := w.Now().UTC()
	every := w.Config.RecheckInterval
	if every <= 0 {
		every = 24 * time.Hour
	}
	lo, hi := now.Add(notify.ExpiringWindow-every), now.Add(notify.ExpiringWindow)
	cursor := ""
	for {
		vs, next, err := w.Catalog.ListVersions(ctx, core.VersionFilter{
			States: []core.VersionState{core.StateApproved}, Page: core.Page{Limit: 500, Cursor: cursor}})
		if err != nil {
			return err
		}
		for _, v := range vs {
			if v.ExpiresAt != nil && v.ExpiresAt.After(lo) && !v.ExpiresAt.After(hi) {
				if err := w.Notifier.VersionExpiring(ctx, v); err != nil {
					w.Log.ErrorContext(ctx, "expiring notification", "version", v.ID, "err", err)
				}
			}
		}
		if next == "" {
			return nil
		}
		cursor = next
	}
}

// Start begins processing jobs; Stop waits for running jobs.
func (w *Worker) Start(ctx context.Context) error {
	ctx, w.cancel = context.WithCancel(ctx)
	if w.bg != nil {
		go func() {
			if err := w.bg(ctx); err != nil && !errors.Is(err, context.Canceled) {
				w.Log.Error("background loop stopped", "err", err)
			}
		}()
	}
	return w.start(ctx)
}

func (w *Worker) Stop(ctx context.Context) error {
	err := w.stop(ctx)
	if w.cancel != nil {
		w.cancel()
	}
	w.Close()
	return err
}

// Run processes jobs and serves /metrics, /healthz and /readyz on the metrics address until a signal.
func (w *Worker) Run(ctx context.Context) error {
	ctx, stop := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
	defer stop()
	ln, err := (&net.ListenConfig{}).Listen(ctx, "tcp", w.Config.MetricsAddr)
	if err != nil {
		return fmt.Errorf("listen %s: %w", w.Config.MetricsAddr, err)
	}
	checks := w.readiness()
	mux := http.NewServeMux()
	mux.Handle("/metrics", w.tel.Handler())
	mux.HandleFunc("/healthz", func(rw http.ResponseWriter, _ *http.Request) { _, _ = rw.Write([]byte("ok\n")) })
	mux.HandleFunc("/readyz", func(rw http.ResponseWriter, r *http.Request) {
		cctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		defer cancel()
		var failed []string
		for name, fn := range checks {
			if err := fn(cctx); err != nil {
				failed = append(failed, name)
			}
		}
		if len(failed) > 0 {
			http.Error(rw, "not ready: "+strings.Join(failed, ","), http.StatusServiceUnavailable)
			return
		}
		_, _ = rw.Write([]byte("ok\n"))
	})
	hs := &http.Server{Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	go func() { _ = hs.Serve(ln) }()
	if err := w.Start(ctx); err != nil {
		_ = hs.Close()
		return err
	}
	w.Log.Info("worker running", "role", w.Role, "metrics", ln.Addr().String())
	<-ctx.Done()
	sctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), w.Config.ShutdownTimeout)
	defer cancel()
	err = w.Stop(sctx)
	return errors.Join(err, hs.Shutdown(sctx))
}
