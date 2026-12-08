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
	switch item.Status {
	case core.ItemApproved:
		return s.finishApproval(ctx, v, item)
	case core.ItemRejected:
		if v.State == core.StateQuarantined {
			return s.transition(ctx, v, core.StateRejected, "policy reject after hold")
		}
		return nil
	}
	if v.State != core.StateQuarantined {
		return nil
	}

	now := s.now()
	scans, err := s.Catalog.ListScans(ctx, v.ID)
	if err != nil {
		return err
	}
	feeds := make([]core.Feed, 0, len(req.Feeds))
	approved := make(map[string][]core.Version, len(req.Feeds))
	for _, name := range req.Feeds {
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
		o, err := s.Policy.Evaluate(ctx, core.PolicyInput{Version: v, Feed: f, Requester: req.Requester, Scans: scans, Now: now, Approved: approved})
		if err != nil {
			return err
		}
		outcomes = append(outcomes, o)
	}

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
	case allApprove:
		return s.approve(ctx, v, item, feeds, outcomes, now)
	case allReject:
		d := core.Decision{RequestItemID: item.ID, VersionID: v.ID, Kind: core.DecisionReject, Decider: core.SystemPrincipal,
			Reason: strings.Join(mergeReasons(outcomes), "; "), DecidedAt: now}
		if _, err := s.Catalog.RecordDecision(ctx, d); err != nil {
			return err
		}
		return s.transition(ctx, v, core.StateRejected, d.Reason)
	}
	review := core.Outcome{Kind: core.OutcomeNeedsReview, Reasons: mergeReasons(outcomes), RuleIDs: mergeRules(outcomes)}
	if err := s.Catalog.SetItemOutcome(ctx, item.ID, review); err != nil {
		return err
	}
	return s.transition(ctx, v, core.StateNeedsReview, "policy needs review after hold")
}

func (s *Scheduler) approve(ctx context.Context, v core.Version, item core.RequestItem, feeds []core.Feed, outcomes []core.Outcome, now time.Time) error {
	names := make([]string, len(feeds))
	var expires *time.Time
	for i, f := range feeds {
		names[i] = f.Name
		if e := outcomes[i].ExpiresAt; e != nil && (expires == nil || e.Before(*expires)) {
			expires = e
		}
	}
	approve := core.Outcome{Kind: core.OutcomeAutoApprove, ExpiresAt: expires, Reasons: mergeReasons(outcomes), RuleIDs: mergeRules(outcomes)}
	if err := s.Catalog.SetItemOutcome(ctx, item.ID, approve); err != nil {
		return err
	}
	d, err := s.Catalog.RecordDecision(ctx, core.Decision{RequestItemID: item.ID, VersionID: v.ID, Kind: core.DecisionApprove,
		Decider: core.SystemPrincipal, Feeds: names, ExpiresAt: expires, Reason: "release-age gate passed", DecidedAt: now})
	if err != nil {
		return err
	}
	return s.complete(ctx, v, d, feeds)
}

// finishApproval repairs an approval that stopped between the decision and the feed rows.
func (s *Scheduler) finishApproval(ctx context.Context, v core.Version, item core.RequestItem) error {
	if v.State != core.StateQuarantined && v.State != core.StateApproved {
		return nil
	}
	ds, err := s.Catalog.ListDecisions(ctx, v.ID)
	if err != nil {
		return err
	}
	i := slices.IndexFunc(ds, func(d core.Decision) bool {
		return d.RequestItemID == item.ID && d.Kind == core.DecisionApprove && d.Decider.Subject == core.SystemPrincipal.Subject
	})
	if i < 0 {
		return nil
	}
	feeds := make([]core.Feed, 0, len(ds[i].Feeds))
	for _, name := range ds[i].Feeds {
		f, err := s.Catalog.GetFeed(ctx, name)
		if err != nil {
			return err
		}
		feeds = append(feeds, f)
	}
	return s.complete(ctx, v, ds[i], feeds)
}

func (s *Scheduler) complete(ctx context.Context, v core.Version, d core.Decision, feeds []core.Feed) error {
	if v.State == core.StateQuarantined {
		if err := s.transition(ctx, v, core.StateApproved, d.Reason); err != nil {
			return err
		}
	}
	for _, f := range feeds {
		err := s.Catalog.ApproveInFeed(ctx, core.FeedApproval{FeedID: f.ID, VersionID: v.ID, DecisionID: d.ID, ApprovedAt: d.DecidedAt})
		if err != nil && !errors.Is(err, core.ErrAlreadyExists) {
			return err
		}
	}
	return nil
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
