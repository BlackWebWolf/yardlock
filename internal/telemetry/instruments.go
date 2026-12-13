package telemetry

import (
	"context"
	"log/slog"
	"sync"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"
	"go.opentelemetry.io/otel/trace"
)

// Histogram bucket layouts shared by the Yardlock instruments. The SDK defaults are millisecond-shaped and
// would put every scan in the last bucket.
var (
	// FastSeconds: upstream fetches, job runs and DB work, 5 ms to 10 min.
	FastSeconds = []float64{0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10, 30, 60, 120, 300, 600}
	// ScanSeconds: one check or a whole scan, 100 ms to 1 h.
	ScanSeconds = []float64{0.1, 0.25, 0.5, 1, 2.5, 5, 10, 20, 30, 60, 120, 300, 600, 1200, 1800, 3600}
	// DecisionSeconds: request to decision, 1 s (policy) to 30 days (an unattended review).
	DecisionSeconds = []float64{1, 10, 60, 300, 900, 1800, 3600, 4 * 3600, 8 * 3600, 86400, 2 * 86400, 3 * 86400, 7 * 86400, 14 * 86400, 30 * 86400}
	// Bytes: artifact sizes, 10 KiB to 8 GiB.
	Bytes = []float64{10 << 10, 100 << 10, 1 << 20, 10 << 20, 50 << 20, 100 << 20, 250 << 20, 500 << 20, 1 << 30, 2 << 30, 4 << 30, 8 << 30}
)

// Must panics on an instrument creation error: the names are constants, so an error is a programming mistake.
func Must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

// LogHandler adds trace_id and span_id to records logged with a context that carries a recording span,
// so logs and traces link up in Grafana, Datadog and friends.
func LogHandler(h slog.Handler) slog.Handler { return traceHandler{h} }

type traceHandler struct{ slog.Handler }

func (t traceHandler) Handle(ctx context.Context, r slog.Record) error {
	if sc := trace.SpanContextFromContext(ctx); sc.IsValid() {
		r.AddAttrs(slog.String("trace_id", sc.TraceID().String()), slog.String("span_id", sc.SpanID().String()))
	}
	return t.Handler.Handle(ctx, r)
}

func (t traceHandler) WithAttrs(as []slog.Attr) slog.Handler {
	return traceHandler{t.Handler.WithAttrs(as)}
}
func (t traceHandler) WithGroup(name string) slog.Handler {
	return traceHandler{t.Handler.WithGroup(name)}
}

// ObservePool exports a pgx pool's saturation: connections in use, idle and the maximum, and the time spent
// waiting for a connection. name tells the pools of one process apart (main, locks).
func ObservePool(m metric.Meter, name string, pool *pgxpool.Pool) error {
	conns, err := m.Int64ObservableUpDownCounter("yardlock.db.pool.connections",
		metric.WithDescription("Database pool connections by state (acquired, idle, max)."), metric.WithUnit("{connection}"))
	if err != nil {
		return err
	}
	waits, err := m.Int64ObservableCounter("yardlock.db.pool.empty_acquires",
		metric.WithDescription("Acquires that had to wait because every connection was in use."), metric.WithUnit("{acquire}"))
	if err != nil {
		return err
	}
	waited, err := m.Float64ObservableCounter("yardlock.db.pool.empty_acquire_wait",
		metric.WithDescription("Total time acquires waited for a free connection."), metric.WithUnit("s"))
	if err != nil {
		return err
	}
	pa := attribute.String("pool", name)
	acquired := metric.WithAttributes(pa, attribute.String("state", "acquired"))
	idle := metric.WithAttributes(pa, attribute.String("state", "idle"))
	maxc := metric.WithAttributes(pa, attribute.String("state", "max"))
	only := metric.WithAttributes(pa)
	_, err = m.RegisterCallback(func(_ context.Context, o metric.Observer) error {
		s := pool.Stat()
		o.ObserveInt64(conns, int64(s.AcquiredConns()), acquired)
		o.ObserveInt64(conns, int64(s.IdleConns()), idle)
		o.ObserveInt64(conns, int64(s.MaxConns()), maxc)
		o.ObserveInt64(waits, s.EmptyAcquireCount(), only)
		o.ObserveFloat64(waited, s.EmptyAcquireWaitTime().Seconds(), only)
		return nil
	}, conns, waits, waited)
	return err
}

// Cached wraps a loader for observable instruments: every Prometheus scrape and OTLP export runs the
// callbacks, so database-backed gauges reuse a result younger than ttl. Errors are not cached.
func Cached[T any](ttl time.Duration, load func(context.Context) (T, error)) func(context.Context) (T, error) {
	var (
		mu   sync.Mutex
		at   time.Time
		last T
	)
	return func(ctx context.Context) (T, error) {
		mu.Lock()
		defer mu.Unlock()
		if !at.IsZero() && time.Since(at) < ttl {
			return last, nil
		}
		ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		v, err := load(ctx)
		if err != nil {
			return v, err
		}
		last, at = v, time.Now()
		return v, nil
	}
}
