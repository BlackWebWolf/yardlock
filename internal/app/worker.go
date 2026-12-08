package app

import (
	"context"
	"crypto/ed25519"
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
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"github.com/riverqueue/river"
	"github.com/riverqueue/river/riverdriver/riverpgxv5"

	"github.com/BlackWebWolf/yardlock/internal/approval"
	"github.com/BlackWebWolf/yardlock/internal/catalog"
	"github.com/BlackWebWolf/yardlock/internal/config"
	"github.com/BlackWebWolf/yardlock/internal/core"
	"github.com/BlackWebWolf/yardlock/internal/notify"
	"github.com/BlackWebWolf/yardlock/internal/pipeline"
	"github.com/BlackWebWolf/yardlock/internal/queue"
	"github.com/BlackWebWolf/yardlock/internal/scan"
	"github.com/BlackWebWolf/yardlock/internal/scan/integrity"
	"github.com/BlackWebWolf/yardlock/internal/scan/noop"
	"github.com/BlackWebWolf/yardlock/internal/scan/npmheur"
	"github.com/BlackWebWolf/yardlock/internal/scan/vuln"
	"github.com/BlackWebWolf/yardlock/internal/schedule"
)

// Migrate applies the catalog and River migrations; both are idempotent.
func Migrate(ctx context.Context, cfg config.Config) error {
	if err := cfg.Require(config.RoleMigrate); err != nil {
		return err
	}
	pool, err := pgxpool.New(ctx, cfg.DatabaseDSN)
	if err != nil {
		return fmt.Errorf("database: %w", err)
	}
	defer pool.Close()
	if err := catalog.Migrate(ctx, pool); err != nil {
		return err
	}
	return queue.Migrate(ctx, pool)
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
	w := &Worker{Role: role, reg: prometheus.NewRegistry()}
	workers := river.NewWorkers()
	if role == config.RoleJobs {
		o.Workers = workers
		o.Periodic = schedule.PeriodicJobs(schedule.PeriodicConfig{
			ExpireEvery: cfg.ExpireEvery, PromoteEvery: cfg.PromoteEvery, RecheckHour: cfg.RecheckHour,
		})
	}
	d, err := open(ctx, cfg, log, o.Options)
	if err != nil {
		return nil, err
	}
	w.Deps = d
	if role == config.RoleScan {
		err = w.buildScan(workers)
	} else {
		err = w.buildJobs(workers, o)
	}
	if err != nil {
		d.Close()
		return nil, err
	}
	return w, nil
}

func (w *Worker) buildScan(workers *river.Workers) error {
	cfg := w.Config
	key, err := scan.LoadKey(cfg.ScanKeyFile)
	if err != nil {
		return fmt.Errorf("scan key: %w", err)
	}
	scanners, err := buildScanners(cfg, w.Provenance)
	if err != nil {
		return err
	}
	r := &scan.Runner{
		Source: w.Catalog, Blobs: w.Blobs, Key: key, Scanners: scanners, Timeout: cfg.ScanTimeout, Log: w.Log,
		Sink: pipeline.ScanSink{
			VerdictSink: &failureSink{VerdictSink: w.Catalog, versions: w.Catalog, notifier: w.Notifier, log: w.Log},
			Items:       w.Catalog, Queue: w.Queue,
		},
	}
	if err := r.Register(workers); err != nil {
		return err
	}
	client, err := river.NewClient(riverpgxv5.New(w.Pool), &river.Config{
		MaxAttempts: queue.DefaultMaxAttempts, Workers: workers,
		Queues: map[string]river.QueueConfig{ScanQueue: {MaxWorkers: cfg.ScanConcurrency}},
	})
	if err != nil {
		return fmt.Errorf("river scan worker: %w", err)
	}
	w.start, w.stop = client.Start, client.Stop
	w.Log.Info("scan worker ready", "key_id", scan.KeyID(key.Public().(ed25519.PublicKey)), "scanners", cfg.Scanners)
	return nil
}

func buildScanners(cfg config.Config, src integrity.Source) ([]core.Scanner, error) {
	var out []core.Scanner
	for _, name := range cfg.Scanners {
		switch name {
		case "noop":
			out = append(out, noop.Scanner{})
		case "integrity":
			out = append(out, integrity.New(integrity.Config{Source: src}))
		case "npm-heuristics":
			out = append(out, npmheur.New(npmheur.Config{}))
		case "trivy", "osv":
			vc := vuln.Config{Binary: cfg.TrivyBinary, CacheDir: cfg.VulnCacheDir}
			if name == "osv" {
				vc.Binary = cfg.OSVBinary
				s, err := vuln.NewOSV(vc)
				if err != nil {
					return nil, fmt.Errorf("osv: %w", err)
				}
				out = append(out, s)
				continue
			}
			s, err := vuln.NewTrivy(vc)
			if err != nil {
				return nil, fmt.Errorf("trivy: %w", err)
			}
			out = append(out, s)
		default:
			return nil, fmt.Errorf("unknown scanner %q", name)
		}
	}
	return out, nil
}

// failureSink reports error/fail verdicts after storing them.
type failureSink struct {
	scan.VerdictSink
	versions interface {
		GetVersionByID(ctx context.Context, id core.ID) (core.Version, error)
	}
	notifier *notify.Notifier
	log      *slog.Logger
}

func (s *failureSink) SaveScan(ctx context.Context, id core.ID, v core.ScanVerdict) error {
	if err := s.VerdictSink.SaveScan(ctx, id, v); err != nil {
		return err
	}
	if v.Status != core.VerdictError && v.Status != core.VerdictFail {
		return nil
	}
	ver, err := s.versions.GetVersionByID(ctx, id)
	if err == nil {
		err = s.notifier.ScanFailed(ctx, ver, v)
	}
	if err != nil {
		s.log.ErrorContext(ctx, "scan failure notification", "version", id, "err", err)
	}
	return nil
}

func (w *Worker) buildJobs(workers *river.Workers, o WorkerOptions) error {
	pol, err := openPolicy(w.Deps)
	if err != nil {
		return err
	}
	if w.Adapters, err = w.buildAdapters(w.reg, nil); err != nil {
		return err
	}
	s := &schedule.Scheduler{Catalog: w.Catalog, Policy: pol, Queue: w.Queue, Now: w.Now, Logger: w.Log}
	deliver, err := notify.NewDeliverer(w.sinks, notify.DelivererOptions{Logger: w.Log, Now: w.Now})
	if err != nil {
		return fmt.Errorf("notify: %w", err)
	}
	promoter := &approval.Promoter{Store: w.Catalog, Blobs: w.Blobs, Log: w.Log}
	handlers := []struct {
		kind core.JobKind
		h    queue.Handler
	}{
		{core.JobRecheckHold, s.HandleHold},
		{core.JobExpire, func(ctx context.Context, _ core.Job) error { return w.expire(ctx, s) }},
		{core.JobFeedPromote, func(ctx context.Context, _ core.Job) error { return s.PromoteDue(ctx) }},
		{core.JobAdvisoryRecheck, func(ctx context.Context, _ core.Job) error { return w.recheck(ctx, s) }},
		{core.JobNotify, deliver.Handle},
		{core.JobPromote, promoter.Handle},
	}
	for _, x := range handlers {
		if err := queue.Register(workers, x.kind, x.h); err != nil {
			return err
		}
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
	w.bg = pol.Run
	w.Log.Info("jobs worker ready")
	return nil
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

// recheck runs the nightly advisory re-scan, then announces versions that entered the expiry
// window during the last day, so each version is announced once.
func (w *Worker) recheck(ctx context.Context, s *schedule.Scheduler) error {
	if err := s.RecheckAll(ctx); err != nil {
		return err
	}
	now := w.Now().UTC()
	lo, hi := now.Add(notify.ExpiringWindow-24*time.Hour), now.Add(notify.ExpiringWindow)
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
	mux.Handle("/metrics", promhttp.HandlerFor(w.reg, promhttp.HandlerOpts{}))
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
