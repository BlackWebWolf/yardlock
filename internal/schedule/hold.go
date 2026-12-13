package schedule

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/BlackWebWolf/yardlock/internal/core"
)

// HandleHold re-runs policy for a held request item once its release-age gate has passed.
// It is idempotent: finished items and versions no longer in quarantine are left alone.
func (s *Scheduler) HandleHold(ctx context.Context, j core.Job) error {
	if j.Kind != core.JobRecheckHold {
		return fmt.Errorf("%w: job kind %q", core.ErrInvalid, j.Kind)
	}
	req, err := s.store().RequestForItem(ctx, j.RequestItemID)
	if errors.Is(err, core.ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	idx := slices.IndexFunc(req.Items, func(it core.RequestItem) bool { return it.ID == j.RequestItemID })
	if idx < 0 {
		return nil
	}
	item := req.Items[idx]
	v, err := s.Catalog.GetVersionByID(ctx, item.VersionID)
	if err != nil {
		return err
	}
	// A later chain step holds a version that is already approved in the feed before it.
	step := v.State == core.StateApproved && item.Feed != ""
	if item.Status != core.ItemPending || (v.State != core.StateQuarantined && !step) {
		return nil
	}

	now := s.now()
	scans, err := s.Catalog.ListScans(ctx, v.ID)
	if err != nil {
		return err
	}
	fresh := core.FreshVerdicts(scans, v)
	if step {
		fresh = core.LatestVerdicts(scans)
	}
	latest := core.TrustedVerdicts(fresh, v, s.VerifyScan)
	decisions, err := s.Catalog.ListDecisions(ctx, v.ID)
	if err != nil {
		return err
	}
	rejected := core.HumanRejection(decisions)
	names := req.ItemFeeds(item)
	feeds := make([]core.Feed, 0, len(names))
	approved := make(map[string][]core.Version, len(names))
	for _, name := range names {
		f, err := s.Catalog.GetFeed(ctx, name)
		if err != nil {
			return err
		}
		if approved[name], err = s.Catalog.ApprovedVersions(ctx, name, v.PackageID, now); err != nil {
			return err
		}
		feeds = append(feeds, f)
	}
	outcomes := make([]core.Outcome, 0, len(feeds))
	for _, f := range feeds {
		o, err := s.Policy.Evaluate(ctx, core.PolicyInput{Version: v, Feed: f, Requester: req.Requester, RequestKind: req.Kind, RequestedAt: req.CreatedAt, Scans: latest, Now: now, Approved: approved,
			HumanRejection: rejected})
		if err != nil {
			return err
		}
		outcomes = append(outcomes, o)
	}

	missing := core.RequiredMissing(s.Policy, v.Ref.Format, names, latest)
	var until *time.Time
	allApprove, allReject := true, true
	for _, o := range outcomes {
		allApprove = allApprove && o.Kind == core.OutcomeAutoApprove
		allReject = allReject && o.Kind == core.OutcomeReject
		if o.Kind == core.OutcomeHold {
			u := now.Add(minHoldDelay)
			if o.Until != nil && o.Until.After(u) {
				u = o.Until.UTC()
			}
			if until == nil || u.After(*until) {
				until = &u
			}
		}
	}
	switch {
	case until != nil:
		hold := core.Outcome{Kind: core.OutcomeHold, Until: until, Reasons: mergeReasons(outcomes), RuleIDs: mergeRules(outcomes)}
		if err := s.Catalog.SetItemOutcome(ctx, item.ID, hold); err != nil {
			return err
		}
		return ScheduleHold(ctx, s.Queue, item.ID, v.ID, *until)
	case allApprove && len(missing) > 0:
		outcomes = append(outcomes, core.Outcome{Reasons: []string{"auto-approve refused: required scanners missing: " + strings.Join(missing, ", ")},
			RuleIDs: []string{core.RuleRequiredMissing}})
	case allApprove && core.AutoApproveAllowed(latest):
		return s.approve(ctx, req, item, outcomes, now)
	case allReject:
		reason := "policy reject after hold: " + strings.Join(mergeReasons(outcomes), "; ")
		if err := s.Catalog.SetItemOutcome(ctx, item.ID, core.Outcome{Kind: core.OutcomeReject, Reasons: mergeReasons(outcomes), RuleIDs: mergeRules(outcomes)}); err != nil {
			return err
		}
		return s.autoDecide(ctx, req, item, core.DecisionReject, nil, reason, now)
	}
	review := core.Outcome{Kind: core.OutcomeNeedsReview, Reasons: mergeReasons(outcomes), RuleIDs: mergeRules(outcomes)}
	if err := s.Catalog.SetItemOutcome(ctx, item.ID, review); err != nil {
		return err
	}
	if req.Status != core.RequestReview {
		if err := s.Catalog.SetRequestStatus(ctx, req.ID, core.RequestReview); err != nil {
			return err
		}
	}
	if step {
		return nil
	}
	return s.transition(ctx, v, core.StateNeedsReview, "policy needs review after hold")
}

func (s *Scheduler) approve(ctx context.Context, req core.Request, item core.RequestItem, outcomes []core.Outcome, now time.Time) error {
	var expires *time.Time
	for _, o := range outcomes {
		if e := o.ExpiresAt; e != nil && (expires == nil || e.Before(*expires)) {
			expires = e
		}
	}
	if req.ExpiresAt != nil && (expires == nil || req.ExpiresAt.Before(*expires)) {
		expires = req.ExpiresAt
	}
	approve := core.Outcome{Kind: core.OutcomeAutoApprove, ExpiresAt: expires, Reasons: mergeReasons(outcomes), RuleIDs: mergeRules(outcomes)}
	if err := s.Catalog.SetItemOutcome(ctx, item.ID, approve); err != nil {
		return err
	}
	return s.autoDecide(ctx, req, item, core.DecisionApprove, expires, "release-age gate passed", now)
}

// autoDecide applies a policy decision through Catalog.AutoDecide: transition, decision, feed rows,
// promote job and audit commit together; an item someone else already decided is done.
func (s *Scheduler) autoDecide(ctx context.Context, req core.Request, item core.RequestItem, kind core.DecisionKind, expires *time.Time, reason string, now time.Time) error {
	ad, ok := s.Catalog.(core.AutoDecider)
	if !ok {
		return fmt.Errorf("%w: catalog cannot decide atomically", core.ErrInvalid)
	}
	in := core.DecideInput{RequestID: req.ID, ItemIDs: []core.ID{item.ID}, Kind: kind, Decider: core.SystemPrincipal,
		Feeds: req.ItemFeeds(item), ExpiresAt: expires, Reason: reason, At: now}
	res, err := ad.AutoDecide(ctx, in)
	if errors.Is(err, core.ErrConflict) {
		return nil
	}
	if err != nil {
		return err
	}
	s.completed(ctx, res.Request)
	return nil
}

// completed tells the hooks about a request a job decided; a request still pending is ignored.
func (s *Scheduler) completed(ctx context.Context, r core.Request) {
	if s.Hooks == nil || r.Status != core.RequestDecided {
		return
	}
	if err := s.Hooks.OnRequestCompleted(ctx, r); err != nil {
		s.log().ErrorContext(ctx, "request completed hook", "request", r.ID, "err", err)
	}
}

func (s *Scheduler) transition(ctx context.Context, v core.Version, to core.VersionState, reason string) error {
	_, err := s.Catalog.Transition(ctx, core.TransitionInput{VersionID: v.ID, From: v.State, To: to, Actor: core.SystemPrincipal, Reason: reason})
	if errors.Is(err, core.ErrConflict) {
		return nil
	}
	return err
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
