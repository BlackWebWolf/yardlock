// Package pipeline drives a request from creation to a decision: fetch, scan, evaluate.
// Every step is an idempotent River job keyed by the request item.
package pipeline

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/riverqueue/river"

	"github.com/BlackWebWolf/yardlock/internal/core"
	"github.com/BlackWebWolf/yardlock/internal/queue"
)

// Actor is the principal recorded for pipeline-driven transitions.
var Actor = core.Principal{Subject: "system:pipeline", Display: "pipeline", Kind: core.PrincipalSystem}

const DefaultScanTimeout = 30 * time.Minute

// Store is the slice of the catalog the pipeline uses.
type Store interface {
	GetRequestByItem(ctx context.Context, itemID core.ID) (core.Request, error)
	SetRequestStatus(ctx context.Context, id core.ID, s core.RequestStatus) error
	SetItemOutcome(ctx context.Context, itemID core.ID, o core.Outcome) error
	GetVersionByID(ctx context.Context, id core.ID) (core.Version, error)
	Transition(ctx context.Context, in core.TransitionInput) (core.Version, error)
	ListScans(ctx context.Context, versionID core.ID) ([]core.ScanVerdict, error)
	ListDecisions(ctx context.Context, versionID core.ID) ([]core.Decision, error)
	GetFeed(ctx context.Context, name string) (core.Feed, error)
	ApprovedVersions(ctx context.Context, feed string, packageID core.ID, now time.Time) ([]core.Version, error)
	AutoDecide(ctx context.Context, in core.DecideInput) (core.DecideResult, error)
	RejectItem(ctx context.Context, itemID core.ID, decider core.Principal, reason string) error
	PendingItemsOnRevoked(ctx context.Context, limit int) ([]core.RequestItem, error)
}

// DecisionHook is told about decisions the pipeline takes itself (api.Hooks satisfies it).
type DecisionHook interface {
	OnDecision(ctx context.Context, e core.DecisionEvent) error
	OnRequestCompleted(ctx context.Context, r core.Request) error
}

type Config struct {
	Store    Store
	Adapters map[core.Format]core.FormatAdapter
	Policy   core.PolicyEngine
	Queue    core.Queue
	Notifier core.Notifier
	Hooks    DecisionHook
	// VerifyScan reports whether a stored verdict carries a valid signature from a trusted key.
	VerifyScan func(core.ScanVerdict) bool
	// Permanent classifies format-specific verification errors that retrying cannot fix.
	Permanent func(error) bool
	// ScanTimeout is how long a quarantined version may wait for its verdict before the item goes to review.
	ScanTimeout time.Duration
	Now         func() time.Time
	Log         *slog.Logger
	// Metrics, when set, counts outcomes and the rules behind them.
	Metrics *Metrics
}

type Pipeline struct{ cfg Config }

func New(c Config) *Pipeline {
	if c.Now == nil {
		c.Now = time.Now
	}
	if c.Log == nil {
		c.Log = slog.Default()
	}
	if c.ScanTimeout <= 0 {
		c.ScanTimeout = DefaultScanTimeout
	}
	return &Pipeline{cfg: c}
}

// Register adds the fetch and evaluate workers; scan is registered by the scan role.
func (p *Pipeline) Register(w *river.Workers) error {
	for kind, h := range map[core.JobKind]queue.Handler{core.JobFetch: p.HandleFetch, core.JobEvaluate: p.HandleEvaluate} {
		if err := queue.Register(w, kind, h); err != nil {
			return err
		}
	}
	return nil
}

func (p *Pipeline) now() time.Time { return p.cfg.Now().UTC() }

// item loads the request item of a job; ok is false when there is nothing left to do.
func (p *Pipeline) item(ctx context.Context, j core.Job) (core.Request, core.RequestItem, bool, error) {
	req, err := p.cfg.Store.GetRequestByItem(ctx, j.RequestItemID)
	if errors.Is(err, core.ErrNotFound) {
		return req, core.RequestItem{}, false, nil
	}
	if err != nil {
		return req, core.RequestItem{}, false, err
	}
	for _, it := range req.Items {
		if it.ID == j.RequestItemID {
			ok := it.Status == core.ItemPending && req.Status != core.RequestCancelled && req.Status != core.RequestDecided
			return req, it, ok, nil
		}
	}
	return req, core.RequestItem{}, false, nil
}

func (p *Pipeline) transition(ctx context.Context, v core.Version, to core.VersionState, reason string) (core.Version, error) {
	return p.cfg.Store.Transition(ctx, core.TransitionInput{VersionID: v.ID, From: v.State, To: to, Actor: Actor, Reason: reason})
}

func (p *Pipeline) enqueueEvaluate(ctx context.Context, item core.RequestItem, at *time.Time, key string) error {
	return p.cfg.Queue.Enqueue(ctx, core.Job{Kind: core.JobEvaluate, VersionID: item.VersionID, RequestItemID: item.ID},
		core.EnqueueOpts{RunAt: at, UniqueKey: key})
}

func (p *Pipeline) notify(ctx context.Context, n core.Notification) {
	if p.cfg.Notifier == nil {
		return
	}
	if err := p.cfg.Notifier.Notify(ctx, n); err != nil {
		p.cfg.Log.ErrorContext(ctx, "pipeline notification", "kind", n.Kind, "err", err)
	}
}

// RequestHook re-enqueues the fetch job after commit. Catalog.CreateRequest already enqueues it in the
// request's transaction; the shared unique key makes this a no-op while that job is alive.
type RequestHook struct{ Queue core.Queue }

func (h RequestHook) OnRequestCreated(ctx context.Context, r core.Request) error {
	var errs []error
	for _, it := range r.Items {
		errs = append(errs, h.Queue.Enqueue(ctx, core.Job{Kind: core.JobFetch, VersionID: it.VersionID, RequestItemID: it.ID},
			core.EnqueueOpts{UniqueKey: fmt.Sprintf("fetch:%d", it.ID)}))
	}
	return errors.Join(errs...)
}

func (RequestHook) OnDecision(context.Context, core.DecisionEvent) error { return nil }

func (RequestHook) OnRequestCompleted(context.Context, core.Request) error { return nil }
