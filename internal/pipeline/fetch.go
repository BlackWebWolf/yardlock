package pipeline

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"github.com/BlackWebWolf/yardlock/internal/core"
)

// HandleFetch moves a requested version to quarantine and starts its scan. Verification failures
// reject the item; any other error is returned for River to retry.
func (p *Pipeline) HandleFetch(ctx context.Context, j core.Job) error {
	if j.Kind != core.JobFetch {
		return fmt.Errorf("%w: job kind %q", core.ErrInvalid, j.Kind)
	}
	req, item, ok, err := p.item(ctx, j)
	if err != nil || !ok {
		return err
	}
	st := p.cfg.Store
	v, err := st.GetVersionByID(ctx, item.VersionID)
	if err != nil {
		return err
	}
	if v.State == core.StateRevoked {
		return p.rejectRevoked(ctx, req, item, v)
	}
	if req.Status == core.RequestOpen {
		if err := st.SetRequestStatus(ctx, req.ID, core.RequestScanning); err != nil {
			return err
		}
	}
	var reuse []core.ScanVerdict
	switch v.State {
	case core.StateDiscovered, core.StateRejected, core.StateExpired:
		if v.State == core.StateRejected && req.Kind != core.RequestRenewal {
			if reuse, err = p.reusableVerdicts(ctx, v); err != nil {
				return err
			}
		}
		if v, err = p.transition(ctx, v, core.StateRequested, fmt.Sprintf("request %d", req.ID)); err != nil {
			return err
		}
	}
	if v.State == core.StateRequested {
		if v, err = p.fetch(ctx, req, item, v); err != nil || v.State == core.StateRequested {
			return err
		}
	}
	if v.State != core.StateQuarantined {
		return p.enqueueEvaluate(ctx, item, nil, fmt.Sprintf("evaluate:%d", item.ID))
	}
	if trusted := core.TrustedVerdicts(reuse, v, p.cfg.VerifyScan); reusable(trusted) {
		return p.evaluate(ctx, req, item, v, trusted)
	}
	scans, err := st.ListScans(ctx, v.ID)
	if err != nil {
		return err
	}
	if len(core.FreshVerdicts(scans, v)) > 0 {
		return p.enqueueEvaluate(ctx, item, nil, fmt.Sprintf("evaluate:%d", item.ID))
	}
	err = p.cfg.Queue.Enqueue(ctx, core.Job{Kind: core.JobScan, VersionID: v.ID, RequestItemID: item.ID},
		core.EnqueueOpts{UniqueKey: fmt.Sprintf("scan:%d:%d", v.ID, item.ID)})
	if err != nil {
		return err
	}
	// Watchdog: a scan that never reports sends the item to review instead of leaving it quarantined.
	at := p.now().Add(p.cfg.ScanTimeout)
	return p.enqueueEvaluate(ctx, item, &at, fmt.Sprintf("evaluate-timeout:%d", item.ID))
}

// VerdictReuseWindow is how long the verdicts of a rejected version stand for a new request of it. Re-entering
// requested makes them stale by FreshVerdicts, which would rescan identical bytes.
const VerdictReuseWindow = core.VerdictReuseWindow

// reusableVerdicts returns the newest verdict of every scanner of a rejected version when they are all trusted,
// none is an error, and all finished within VerdictReuseWindow; otherwise nil (scan again).
func (p *Pipeline) reusableVerdicts(ctx context.Context, v core.Version) ([]core.ScanVerdict, error) {
	scans, err := p.cfg.Store.ListScans(ctx, v.ID)
	if err != nil {
		return nil, err
	}
	latest := core.LatestVerdicts(scans)
	if !reusable(core.TrustedVerdicts(latest, v, p.cfg.VerifyScan)) {
		return nil, nil
	}
	for _, s := range latest {
		if p.now().Sub(s.FinishedAt) > VerdictReuseWindow {
			return nil, nil
		}
	}
	return latest, nil
}

func reusable(verdicts []core.ScanVerdict) bool {
	return len(verdicts) > 0 && !slices.ContainsFunc(verdicts, func(s core.ScanVerdict) bool { return s.Status == core.VerdictError })
}

// fetch pulls the version from upstream and quarantines it. It returns the version unchanged
// (still requested) when the item was rejected.
func (p *Pipeline) fetch(ctx context.Context, req core.Request, item core.RequestItem, v core.Version) (core.Version, error) {
	ad, ok := p.cfg.Adapters[v.Ref.Format]
	if !ok {
		return v, p.rejectFetch(ctx, req, item, v, fmt.Errorf("%w: format %s is not enabled", core.ErrInvalid, v.Ref.Format))
	}
	if _, err := ad.FetchUpstream(ctx, core.VersionKey{Ref: v.Ref, Version: v.Name}); err != nil {
		if p.permanent(err) {
			return v, p.rejectFetch(ctx, req, item, v, err)
		}
		return v, err
	}
	cur, err := p.cfg.Store.GetVersionByID(ctx, v.ID)
	if err != nil {
		return v, err
	}
	if cur.Digest == "" {
		return v, p.rejectFetch(ctx, req, item, v, fmt.Errorf("%w: adapter pinned no digest", core.ErrInvalid))
	}
	return p.transition(ctx, cur, core.StateQuarantined, "fetched and pinned")
}

func (p *Pipeline) permanent(err error) bool {
	if errors.Is(err, core.ErrDigestMismatch) || errors.Is(err, core.ErrNotFound) || errors.Is(err, core.ErrInvalid) {
		return true
	}
	return p.cfg.Permanent != nil && p.cfg.Permanent(err)
}

func (p *Pipeline) rejectFetch(ctx context.Context, req core.Request, item core.RequestItem, v core.Version, cause error) error {
	reason := "upstream fetch failed: " + cause.Error()
	p.cfg.Metrics.outcome(ctx, v.Ref.Format, core.Outcome{Kind: core.OutcomeReject, RuleIDs: []string{"pipeline.fetch"}})
	return p.rejectItem(ctx, item, "pipeline.fetch", reason, core.Notification{Kind: core.NotifyFetchRejected, RequestID: req.ID,
		VersionID: v.ID, Subject: fmt.Sprintf("Rejected %s@%s: upstream verification failed", v.Ref, v.Name), Body: reason})
}

// rejectItem records a reject outcome and decision for the item, then sends n; a decided item is done.
func (p *Pipeline) rejectItem(ctx context.Context, item core.RequestItem, rule, reason string, n core.Notification) error {
	out := core.Outcome{Kind: core.OutcomeReject, Reasons: []string{reason}, RuleIDs: []string{rule}}
	if err := p.cfg.Store.SetItemOutcome(ctx, item.ID, out); err != nil {
		return err
	}
	err := p.cfg.Store.RejectItem(ctx, item.ID, Actor, reason)
	if errors.Is(err, core.ErrConflict) {
		return nil
	}
	if err != nil {
		return err
	}
	p.notify(ctx, n)
	if req, err := p.cfg.Store.GetRequestByItem(ctx, item.ID); err != nil {
		p.cfg.Log.ErrorContext(ctx, "request after refusal", "item", item.ID, "err", err)
	} else {
		p.completed(ctx, req)
	}
	return nil
}

// completed tells the hooks about a request the pipeline settled; a request still pending is ignored.
func (p *Pipeline) completed(ctx context.Context, req core.Request) {
	if p.cfg.Hooks == nil || req.Status != core.RequestDecided {
		return
	}
	if err := p.cfg.Hooks.OnRequestCompleted(ctx, req); err != nil {
		p.cfg.Log.ErrorContext(ctx, "request completed hook", "request", req.ID, "err", err)
	}
}
