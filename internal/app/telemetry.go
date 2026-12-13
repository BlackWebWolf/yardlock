package app

import (
	"context"
	"time"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"

	"github.com/BlackWebWolf/yardlock/internal/catalog"
	"github.com/BlackWebWolf/yardlock/internal/core"
	"github.com/BlackWebWolf/yardlock/internal/telemetry"
)

// expiringWindow is the look-ahead of yardlock.approvals.expiring.
const expiringWindow = 7 * 24 * time.Hour

// stateCacheFor bounds how often the database-backed gauges query: once per scrape or export at most, and
// no more than once a minute.
const stateCacheFor = time.Minute

func (d *Deps) meter() metric.Meter { return d.Telemetry.Meter() }

// meteredCatalog counts pulls and refusals per format. It embeds the concrete catalog so the adapters' type
// assertions on optional catalog interfaces (tags, OCI structure, h1 hashes) still see every method.
type meteredCatalog struct {
	*catalog.Catalog
	format attribute.KeyValue
	m      *serveMetrics
}

type serveMetrics struct {
	pulls   metric.Int64Counter
	blocked metric.Int64Counter
}

func newServeMetrics(m metric.Meter) *serveMetrics {
	return &serveMetrics{
		pulls: telemetry.Must(m.Int64Counter("yardlock.pulls",
			metric.WithDescription("Artifact downloads by format, feed and whether they were served (false: refused after lookup, e.g. not servable or digest check failed)."),
			metric.WithUnit("{pull}"))),
		blocked: telemetry.Must(m.Int64Counter("yardlock.blocked",
			metric.WithDescription("Requests for versions not approved for the feed, by format, feed and shadow (served anyway in shadow mode)."),
			metric.WithUnit("{request}"))),
	}
}

func (c meteredCatalog) LogPull(ctx context.Context, p core.PullRecord) error {
	c.m.pulls.Add(ctx, 1, metric.WithAttributes(c.format, attribute.String("feed", p.Feed), attribute.Bool("served", p.Served)))
	return c.Catalog.LogPull(ctx, p)
}

func (c meteredCatalog) LogBlocked(ctx context.Context, b core.BlockedRecord) error {
	c.m.blocked.Add(ctx, 1, metric.WithAttributes(c.format, attribute.String("feed", b.Feed), attribute.Bool("shadow", b.WouldBlock)))
	return c.Catalog.LogBlocked(ctx, b)
}

// formatDeps are the adapter deps of one format, with pulls and refusals counted under it.
func (d *Deps) formatDeps(deps core.AdapterDeps, f core.Format) core.AdapterDeps {
	if c, ok := deps.Catalog.(*catalog.Catalog); ok && d.serve != nil {
		deps.Catalog = meteredCatalog{Catalog: c, format: attribute.String("format", string(f)), m: d.serve}
	}
	return deps
}

// decisionMetrics is an api.Hooks that records requests created and how long they waited for a decision.
type decisionMetrics struct {
	created   metric.Int64Counter
	decisions metric.Int64Counter
	latency   metric.Float64Histogram
	now       func() time.Time
}

func newDecisionMetrics(m metric.Meter, now func() time.Time) *decisionMetrics {
	return &decisionMetrics{
		created: telemetry.Must(m.Int64Counter("yardlock.requests.created",
			metric.WithDescription("Requests created, by kind (normal, seed, break_glass, renewal)."), metric.WithUnit("{request}"))),
		decisions: telemetry.Must(m.Int64Counter("yardlock.decisions",
			metric.WithDescription("Decisions on request items, by decision and decider kind (system = policy)."), metric.WithUnit("{decision}"))),
		latency: telemetry.Must(m.Float64Histogram("yardlock.decision.latency",
			metric.WithDescription("Time from a request being created to the decision on an item, by decision and decider kind."),
			metric.WithUnit("s"), metric.WithExplicitBucketBoundaries(telemetry.DecisionSeconds...))),
		now: now,
	}
}

func (m *decisionMetrics) OnRequestCreated(ctx context.Context, r core.Request) error {
	kind := r.Kind
	if kind == "" {
		kind = core.RequestNormal
	}
	m.created.Add(ctx, 1, metric.WithAttributes(attribute.String("kind", string(kind))))
	return nil
}

func (m *decisionMetrics) OnDecision(ctx context.Context, e core.DecisionEvent) error {
	attrs := metric.WithAttributes(attribute.String("decision", string(e.Decision.Kind)),
		attribute.String("decider.kind", string(e.Decision.Decider.Kind)))
	m.decisions.Add(ctx, 1, attrs)
	if e.Request == nil || e.Request.CreatedAt.IsZero() {
		return nil
	}
	at := e.Decision.DecidedAt
	if at.IsZero() {
		at = m.now()
	}
	if d := at.Sub(e.Request.CreatedAt); d >= 0 {
		m.latency.Record(ctx, d.Seconds(), attrs)
	}
	return nil
}

func (*decisionMetrics) OnRequestCompleted(context.Context, core.Request) error { return nil }

// observeState exports the catalog state: the review backlog per feed and its oldest age (reviews must not
// stall), versions per state and approvals about to expire. Every jobs replica reports the same numbers.
func observeState(m metric.Meter, c *catalog.Catalog) error {
	pending, err := m.Int64ObservableGauge("yardlock.requests.pending",
		metric.WithDescription("Unsettled requests by status (open, scanning, needs_review) and feed."), metric.WithUnit("{request}"))
	if err != nil {
		return err
	}
	oldest, err := m.Float64ObservableGauge("yardlock.requests.oldest_age",
		metric.WithDescription("Age of the oldest unsettled request, by status and feed."), metric.WithUnit("s"))
	if err != nil {
		return err
	}
	versions, err := m.Int64ObservableGauge("yardlock.versions",
		metric.WithDescription("Versions in the catalog by state."), metric.WithUnit("{version}"))
	if err != nil {
		return err
	}
	expiring, err := m.Int64ObservableGauge("yardlock.approvals.expiring",
		metric.WithDescription("Approved versions whose approval ends within 7 days."), metric.WithUnit("{version}"))
	if err != nil {
		return err
	}
	snap := telemetry.Cached(stateCacheFor, func(ctx context.Context) (catalog.Snapshot, error) { return c.Snapshot(ctx, expiringWindow) })
	_, err = m.RegisterCallback(func(ctx context.Context, o metric.Observer) error {
		s, err := snap(ctx)
		if err != nil {
			return err
		}
		for _, r := range s.Requests {
			attrs := metric.WithAttributes(attribute.String("status", r.Status), attribute.String("feed", r.Feed))
			o.ObserveInt64(pending, r.Count, attrs)
			o.ObserveFloat64(oldest, r.OldestAge.Seconds(), attrs)
		}
		for state, n := range s.Versions {
			o.ObserveInt64(versions, n, metric.WithAttributes(attribute.String("state", state)))
		}
		o.ObserveInt64(expiring, s.Expiring)
		return nil
	}, pending, oldest, versions, expiring)
	return err
}

// policyReloads counts policy file reloads by result; a failed reload keeps the previous rules.
func policyReloads(m metric.Meter) func(error) {
	c := telemetry.Must(m.Int64Counter("yardlock.policy.reloads",
		metric.WithDescription("Policy file reloads by result (ok, error); on error the previous rules stay in force."),
		metric.WithUnit("{reload}")))
	ok, failed := metric.WithAttributes(attribute.String("result", "ok")), metric.WithAttributes(attribute.String("result", "error"))
	return func(err error) {
		if err != nil {
			c.Add(context.Background(), 1, failed)
			return
		}
		c.Add(context.Background(), 1, ok)
	}
}
