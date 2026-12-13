package pipeline

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/BlackWebWolf/yardlock/internal/core"
	"github.com/BlackWebWolf/yardlock/internal/schedule"
)

const minHold = time.Minute

// HandleEvaluate runs policy for one request item and applies the outcome.
func (p *Pipeline) HandleEvaluate(ctx context.Context, j core.Job) error {
	if j.Kind != core.JobEvaluate {
		return fmt.Errorf("%w: job kind %q", core.ErrInvalid, j.Kind)
	}
	req, item, ok, err := p.item(ctx, j)
	if err != nil || !ok {
		return err
	}
	// Renewals extend an existing approval and are decided by people only.
	if req.Kind == core.RequestRenewal {
		return nil
	}
	st := p.cfg.Store
	v, err := st.GetVersionByID(ctx, item.VersionID)
	if err != nil {
		return err
	}
	timedOut := item.Outcome != nil && slices.Contains(item.Outcome.RuleIDs, core.RuleScanTimeout)
	switch v.State {
	case core.StateQuarantined, core.StateApproved:
	case core.StateNeedsReview:
		// Reviews belong to people. Policy runs for a new item joining the review, for late scan results of an item
		// that timed out, and to finish an interrupted policy decision.
		interrupted := item.Outcome != nil && (item.Outcome.Kind == core.OutcomeAutoApprove || item.Outcome.Kind == core.OutcomeReject)
		if item.Outcome != nil && !timedOut && !interrupted {
			return nil
		}
	case core.StateRevoked:
		return p.rejectRevoked(ctx, req, item, v)
	default:
		return nil
	}
	scans, err := st.ListScans(ctx, v.ID)
	if err != nil {
		return err
	}
	var verdicts []core.ScanVerdict
	switch {
	case v.State == core.StateQuarantined:
		verdicts = core.FreshVerdicts(scans, v)
		if len(verdicts) == 0 {
			if p.now().Sub(v.StateChangedAt) < p.cfg.ScanTimeout {
				return nil
			}
			return p.apply(ctx, req, item, v, []core.Outcome{scanTimeout()}, nil)
		}
	case v.State == core.StateNeedsReview && timedOut:
		if verdicts = scannedSinceRequest(scans, v); len(verdicts) == 0 {
			return nil
		}
	case v.State == core.StateNeedsReview && item.Outcome == nil:
		if verdicts = core.CurrentVerdicts(scans, v); len(verdicts) == 0 {
			return p.apply(ctx, req, item, v, []core.Outcome{scanTimeout()}, nil)
		}
	default:
		verdicts = core.LatestVerdicts(scans)
	}
	return p.evaluate(ctx, req, item, v, core.TrustedVerdicts(verdicts, v, p.cfg.VerifyScan))
}

func scanTimeout() core.Outcome {
	return core.Outcome{Kind: core.OutcomeNeedsReview, Reasons: []string{"scan did not finish in time"},
		RuleIDs: []string{core.RuleScanTimeout}}
}

// scannedSinceRequest keeps the newest run of every scanner that finished after the version was last requested:
// the results a timed-out item waited for. Without RequestedAt, after the version went to review.
func scannedSinceRequest(scans []core.ScanVerdict, v core.Version) []core.ScanVerdict {
	since := v.StateChangedAt
	if v.RequestedAt != nil {
		since = *v.RequestedAt
	}
	return slices.DeleteFunc(core.LatestVerdicts(scans), func(s core.ScanVerdict) bool { return s.FinishedAt.Before(since) })
}

// evaluate runs policy over trusted verdicts for every feed of the request and applies the outcome.
func (p *Pipeline) evaluate(ctx context.Context, req core.Request, item core.RequestItem, v core.Version, verdicts []core.ScanVerdict) error {
	st := p.cfg.Store
	now := p.now()
	decisions, err := st.ListDecisions(ctx, v.ID)
	if err != nil {
		return err
	}
	rejected := core.HumanRejection(decisions)
	names := req.ItemFeeds(item)
	feeds := make([]core.Feed, 0, len(names))
	approved := make(map[string][]core.Version, len(names))
	for _, name := range names {
		f, err := st.GetFeed(ctx, name)
		if err != nil {
			return err
		}
		if approved[name], err = st.ApprovedVersions(ctx, name, v.PackageID, now); err != nil {
			return err
		}
		feeds = append(feeds, f)
	}
	outcomes := make([]core.Outcome, 0, len(feeds))
	for _, f := range feeds {
		o, err := p.cfg.Policy.Evaluate(ctx, core.PolicyInput{
			Version: v, Feed: f, Requester: req.Requester, RequestKind: req.Kind, RequestedAt: req.CreatedAt,
			Scans: verdicts, Now: now, Approved: approved, HumanRejection: rejected})
		if err != nil {
			return err
		}
		outcomes = append(outcomes, o)
	}
	return p.apply(ctx, req, item, v, outcomes, verdicts)
}

// apply merges the per-feed outcomes: any hold holds, all approve approves, all reject rejects, anything
// else goes to a person.
func (p *Pipeline) apply(ctx context.Context, req core.Request, item core.RequestItem, v core.Version, outcomes []core.Outcome, verdicts []core.ScanVerdict) error {
	merged := core.Outcome{Reasons: mergeReasons(outcomes), RuleIDs: mergeRules(outcomes)}
	allApprove, allReject := true, true
	for _, o := range outcomes {
		allApprove = allApprove && o.Kind == core.OutcomeAutoApprove
		allReject = allReject && o.Kind == core.OutcomeReject
		if o.Kind == core.OutcomeHold {
			u := p.now().Add(minHold)
			if o.Until != nil && o.Until.After(u) {
				u = o.Until.UTC()
			}
			if merged.Until == nil || u.After(*merged.Until) {
				merged.Until = &u
			}
		}
		if o.ExpiresAt != nil && (merged.ExpiresAt == nil || o.ExpiresAt.Before(*merged.ExpiresAt)) {
			merged.ExpiresAt = o.ExpiresAt
		}
	}
	missing := core.RequiredMissing(p.cfg.Policy, v.Ref.Format, req.ItemFeeds(item), verdicts)
	switch {
	case merged.Until != nil:
		merged.Kind = core.OutcomeHold
	case allApprove && len(missing) > 0:
		merged.Kind = core.OutcomeNeedsReview
		merged.Reasons = append(merged.Reasons, "auto-approve refused: required scanners missing: "+strings.Join(missing, ", "))
		merged.RuleIDs = append(merged.RuleIDs, core.RuleRequiredMissing)
	case allApprove && core.AutoApproveAllowed(verdicts):
		merged.Kind = core.OutcomeAutoApprove
	case allApprove:
		merged.Kind = core.OutcomeNeedsReview
		merged.Reasons = append(merged.Reasons, "auto-approve refused: scans missing or not all pass")
		merged.RuleIDs = append(merged.RuleIDs, "pipeline.scan-guard")
	case allReject:
		merged.Kind = core.OutcomeReject
	default:
		merged.Kind = core.OutcomeNeedsReview
	}
	if req.ExpiresAt != nil && (merged.ExpiresAt == nil || req.ExpiresAt.Before(*merged.ExpiresAt)) {
		merged.ExpiresAt = req.ExpiresAt
	}

	st := p.cfg.Store
	if err := st.SetItemOutcome(ctx, item.ID, merged); err != nil {
		return err
	}
	p.cfg.Metrics.outcome(ctx, v.Ref.Format, merged)
	switch merged.Kind {
	case core.OutcomeHold:
		return schedule.ScheduleHold(ctx, p.cfg.Queue, item.ID, v.ID, *merged.Until)
	case core.OutcomeAutoApprove:
		return p.decide(ctx, req, item, v, core.DecisionApprove, merged, "policy auto-approve: "+strings.Join(merged.Reasons, "; "))
	case core.OutcomeReject:
		return p.decide(ctx, req, item, v, core.DecisionReject, merged, "policy reject: "+strings.Join(merged.Reasons, "; "))
	}
	if v.State == core.StateQuarantined {
		if _, err := p.transition(ctx, v, core.StateNeedsReview, "policy needs review"); err != nil && !errors.Is(err, core.ErrConflict) {
			return err
		}
	}
	if req.Status != core.RequestReview {
		if err := st.SetRequestStatus(ctx, req.ID, core.RequestReview); err != nil {
			return err
		}
	}
	subject := fmt.Sprintf("Review needed: %s@%s", v.Ref, v.Name)
	if item.Feed != "" {
		subject += " in " + item.Feed
	}
	p.notify(ctx, core.Notification{Kind: core.NotifyNeedsReview, RequestID: req.ID, VersionID: v.ID,
		Subject: subject, Body: strings.Join(merged.Reasons, "; ")})
	return nil
}

// decide records a system decision atomically (Store.AutoDecide); an already decided item is done.
func (p *Pipeline) decide(ctx context.Context, req core.Request, item core.RequestItem, v core.Version, kind core.DecisionKind, o core.Outcome, reason string) error {
	in := core.DecideInput{RequestID: req.ID, ItemIDs: []core.ID{item.ID}, Kind: kind, Decider: core.SystemPrincipal,
		Feeds: req.ItemFeeds(item), Reason: reason, At: p.now()}
	if kind == core.DecisionApprove {
		in.ExpiresAt = o.ExpiresAt
	}
	res, err := p.cfg.Store.AutoDecide(ctx, in)
	if errors.Is(err, core.ErrConflict) {
		return nil
	}
	if err != nil {
		return err
	}
	if p.cfg.Hooks == nil {
		return nil
	}
	for _, d := range res.Items {
		r := res.Request
		if err := p.cfg.Hooks.OnDecision(ctx, core.DecisionEvent{Decision: d.Decision, Version: d.Version, Request: &r, Item: d.Item}); err != nil {
			p.cfg.Log.ErrorContext(ctx, "decision hook", "item", d.Item.ID, "err", err)
		}
	}
	p.completed(ctx, res.Request)
	return nil
}

func mergeReasons(os []core.Outcome) []string {
	var out []string
	for _, o := range os {
		for _, r := range o.Reasons {
			if !slices.Contains(out, r) {
				out = append(out, r)
			}
		}
	}
	return out
}

func mergeRules(os []core.Outcome) []string {
	var out []string
	for _, o := range os {
		for _, r := range o.RuleIDs {
			if !slices.Contains(out, r) {
				out = append(out, r)
			}
		}
	}
	return out
}
