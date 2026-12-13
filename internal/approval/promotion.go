package approval

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"time"

	"github.com/BlackWebWolf/yardlock/internal/core"
)

// PromotionStore is the catalog surface Promotions needs; *catalog.Catalog implements it.
type PromotionStore interface {
	GetFeed(ctx context.Context, name string) (core.Feed, error)
	GetVersionByID(ctx context.Context, id core.ID) (core.Version, error)
	FeedApprovals(ctx context.Context, versionID core.ID) ([]core.FeedApproval, error)
	ListScans(ctx context.Context, versionID core.ID) ([]core.ScanVerdict, error)
	ListDecisions(ctx context.Context, versionID core.ID) ([]core.Decision, error)
	ApprovedVersions(ctx context.Context, feed string, packageID core.ID, now time.Time) ([]core.Version, error)
	Promote(ctx context.Context, d core.Decision) (core.Decision, error)
	CreateRequest(ctx context.Context, r core.Request) (core.Request, error)
	GetRequest(ctx context.Context, id core.ID) (core.Request, error)
	SetItemOutcome(ctx context.Context, itemID core.ID, o core.Outcome) error
	SetRequestStatus(ctx context.Context, id core.ID, s core.RequestStatus) error
	RequestExpiryCap(ctx context.Context, versionID core.ID) (*time.Time, error)
	LatestFeedItem(ctx context.Context, versionID core.ID, feed string) (core.RequestItem, bool, error)
	OriginRequesters(ctx context.Context, versionID core.ID, feed string) ([]string, error)
	AddOriginRequesters(ctx context.Context, requestID core.ID, subjects []string) error
}

// PromotionResult holds exactly one of Decision (promoted) and Pending (sent to review in the target feed).
type PromotionResult struct {
	Decision *core.Decision
	Pending  *core.Request
}

// Promotions gates every promotion on the target feed (F09): its release-age gate and its policy, over
// verified verdicts only. Anything short of auto-approve becomes a pending request item in the target feed.
type Promotions struct {
	Store  PromotionStore
	Policy core.PolicyEngine
	// VerifyScan reports whether a verdict carries a valid signature from a trusted key; nil trusts none.
	VerifyScan func(core.ScanVerdict) bool
	Notifier   core.Notifier
	Now        func() time.Time
	Log        *slog.Logger
}

const (
	RuleReleaseAge = "promotion.release-age"
	ruleTarget     = "promotion.target-policy"
)

func (p *Promotions) Promote(ctx context.Context, d core.Decision) (PromotionResult, error) {
	if len(d.Feeds) != 1 || d.SourceFeed == "" {
		return PromotionResult{}, fmt.Errorf("%w: promotion needs one target feed and a source feed", core.ErrInvalid)
	}
	now := p.now()
	if d.DecidedAt.IsZero() {
		d.DecidedAt = now
	}
	target, err := p.Store.GetFeed(ctx, d.Feeds[0])
	if err != nil {
		return PromotionResult{}, err
	}
	v, err := p.Store.GetVersionByID(ctx, d.VersionID)
	if err != nil {
		return PromotionResult{}, err
	}
	if err := p.eligible(ctx, v, target, d.SourceFeed, now); err != nil {
		return PromotionResult{}, err
	}
	o, err := p.evaluate(ctx, v, target, d.Decider, now)
	if err != nil {
		return PromotionResult{}, err
	}
	if o.Kind == core.OutcomeAutoApprove {
		dec, err := p.Store.Promote(ctx, d)
		if err != nil {
			return PromotionResult{}, err
		}
		return PromotionResult{Decision: &dec}, nil
	}
	req, err := p.pending(ctx, d, v, target, o)
	if err != nil {
		return PromotionResult{}, err
	}
	return PromotionResult{Pending: &req}, nil
}

// eligible repeats Catalog.Promote's preconditions so a refused promotion never leaves a pending request.
func (p *Promotions) eligible(ctx context.Context, v core.Version, target core.Feed, source string, now time.Time) error {
	if source == target.Name {
		return fmt.Errorf("%w: source and target feed are the same", core.ErrInvalid)
	}
	src, err := p.Store.GetFeed(ctx, source)
	if err != nil {
		return err
	}
	if target.PromotesFrom == nil || *target.PromotesFrom != src.ID {
		return fmt.Errorf("%w: feed %s does not promote from %s", core.ErrInvalid, target.Name, source)
	}
	if !v.Approved(now) {
		return fmt.Errorf("%w: version is %s", core.ErrNotApproved, v.State)
	}
	aps, err := p.Store.FeedApprovals(ctx, v.ID)
	if err != nil {
		return err
	}
	if !slices.ContainsFunc(aps, func(a core.FeedApproval) bool { return a.FeedID == src.ID && a.Active() }) {
		return fmt.Errorf("%w: no active approval in %s", core.ErrNotApproved, source)
	}
	if slices.ContainsFunc(aps, func(a core.FeedApproval) bool { return a.FeedID == target.ID && a.Active() }) {
		return fmt.Errorf("%w: version is already approved in %s", core.ErrAlreadyExists, target.Name)
	}
	return nil
}

func (p *Promotions) evaluate(ctx context.Context, v core.Version, target core.Feed, decider core.Principal, now time.Time) (core.Outcome, error) {
	var gate *core.Outcome
	if target.MinReleaseAge > 0 {
		pub := v.UpstreamPublishedAt
		switch {
		case pub == nil:
			gate = &core.Outcome{Kind: core.OutcomeHold, Reasons: []string{"publish time unknown: release-age gate of " + target.Name + " not met"}}
		case now.Sub(*pub) < target.MinReleaseAge:
			until := pub.Add(target.MinReleaseAge).UTC()
			gate = &core.Outcome{Kind: core.OutcomeHold, Until: &until,
				Reasons: []string{fmt.Sprintf("younger than the %s release-age gate of %s (until %s)", target.MinReleaseAge, target.Name, until.Format(time.RFC3339))}}
		}
		if gate != nil {
			gate.RuleIDs = []string{RuleReleaseAge}
		}
	}
	scans, err := p.Store.ListScans(ctx, v.ID)
	if err != nil {
		return core.Outcome{}, err
	}
	approved, err := p.Store.ApprovedVersions(ctx, target.Name, v.PackageID, now)
	if err != nil {
		return core.Outcome{}, err
	}
	decisions, err := p.Store.ListDecisions(ctx, v.ID)
	if err != nil {
		return core.Outcome{}, err
	}
	verdicts := p.checked(latest(scans), v)
	o, err := p.Policy.Evaluate(ctx, core.PolicyInput{Version: v, Feed: target, Requester: decider,
		Scans: verdicts, Now: now, Approved: map[string][]core.Version{target.Name: approved},
		HumanRejection: core.HumanRejection(decisions)})
	if err != nil {
		return core.Outcome{}, err
	}
	if o.Kind == core.OutcomeAutoApprove {
		if missing := core.RequiredMissing(p.Policy, v.Ref.Format, []string{target.Name}, verdicts); len(missing) > 0 {
			o.Kind, o.ExpiresAt = core.OutcomeNeedsReview, nil
			o.Reasons = append(o.Reasons, "auto-approve refused: required scanners missing: "+strings.Join(missing, ", "))
			o.RuleIDs = append(o.RuleIDs, core.RuleRequiredMissing)
		} else if !core.AutoApproveAllowed(verdicts) {
			o.Kind, o.ExpiresAt = core.OutcomeNeedsReview, nil
			o.Reasons = append(o.Reasons, "auto-approve refused: scans missing or not all pass")
		}
	}
	if gate == nil {
		return o, nil
	}
	gate.Reasons = append(gate.Reasons, o.Reasons...)
	gate.RuleIDs = append(gate.RuleIDs, o.RuleIDs...)
	return *gate, nil
}

func latest(scans []core.ScanVerdict) []core.ScanVerdict {
	var out []core.ScanVerdict
	for i := len(scans) - 1; i >= 0; i-- {
		if !slices.ContainsFunc(out, func(x core.ScanVerdict) bool { return x.Scanner == scans[i].Scanner }) {
			out = append(out, scans[i])
		}
	}
	return out
}

// checked downgrades unsigned, badly signed or re-bound verdicts to error (ADR 0006, F01).
func (p *Promotions) checked(scans []core.ScanVerdict, v core.Version) []core.ScanVerdict {
	out := make([]core.ScanVerdict, len(scans))
	for i, s := range scans {
		out[i] = s
		if p.VerifyScan == nil || !p.VerifyScan(s) || s.Digest != v.Digest || s.VersionID != v.ID {
			out[i].Status, out[i].Summary = core.VerdictError, "untrusted verdict: "+s.Summary
		}
	}
	return out
}

// pending files (or reuses) the review request for the version in the target feed. A system (auto)
// promotion never re-files one a person already rejected. Whoever asked for the version in the source
// feed becomes an origin requester, so they cannot decide the review.
func (p *Promotions) pending(ctx context.Context, d core.Decision, v core.Version, target core.Feed, o core.Outcome) (core.Request, error) {
	origins, err := p.Store.OriginRequesters(ctx, v.ID, d.SourceFeed)
	if err != nil {
		return core.Request{}, err
	}
	it, found, err := p.Store.LatestFeedItem(ctx, v.ID, target.Name)
	if err != nil {
		return core.Request{}, err
	}
	if found && it.Status == core.ItemPending {
		if err := p.Store.AddOriginRequesters(ctx, it.RequestID, origins); err != nil {
			return core.Request{}, err
		}
		return p.Store.GetRequest(ctx, it.RequestID)
	}
	if found && it.Status == core.ItemRejected && d.Decider.Kind == core.PrincipalSystem {
		return p.Store.GetRequest(ctx, it.RequestID)
	}
	capAt, err := p.Store.RequestExpiryCap(ctx, v.ID)
	if err != nil {
		return core.Request{}, err
	}
	if capAt != nil && !capAt.After(d.DecidedAt) {
		return core.Request{}, fmt.Errorf("%w: the approving request's expiry has passed", core.ErrNotApproved)
	}
	why := strings.Join(o.Reasons, "; ")
	reason := fmt.Sprintf("promotion %s -> %s needs review (%s): %s", d.SourceFeed, target.Name, o.Kind, why)
	if d.Reason != "" {
		reason += "\n" + d.Reason
	}
	if d.CI != nil {
		reason += fmt.Sprintf("\npipeline ref %s (protected=%t)", d.CI.Ref, d.CI.RefProtected)
	}
	req, err := p.Store.CreateRequest(ctx, core.Request{
		Requester:        core.Principal{Subject: d.Decider.Subject, Display: d.Decider.Display, Kind: d.Decider.Kind},
		OriginRequesters: origins,
		Reason:           reason, Feeds: []string{target.Name}, Kind: core.RequestNormal, ExpiresAt: capAt,
		Items: []core.RequestItem{{VersionID: v.ID, Key: core.VersionKey{Ref: v.Ref, Version: v.Name}}},
	})
	if err != nil {
		return core.Request{}, err
	}
	out := core.Outcome{Kind: core.OutcomeNeedsReview, Reasons: o.Reasons, RuleIDs: append([]string{ruleTarget}, o.RuleIDs...)}
	if err := p.Store.SetItemOutcome(ctx, req.Items[0].ID, out); err != nil {
		return core.Request{}, err
	}
	if err := p.Store.SetRequestStatus(ctx, req.ID, core.RequestReview); err != nil {
		return core.Request{}, err
	}
	if p.Notifier != nil {
		n := core.Notification{Kind: core.NotifyNeedsReview, RequestID: req.ID, VersionID: v.ID,
			Subject: fmt.Sprintf("Promotion to %s needs review: %s@%s", target.Name, v.Ref, v.Name), Body: why}
		if err := p.Notifier.Notify(ctx, n); err != nil {
			p.log().ErrorContext(ctx, "promotion review notification", "request", req.ID, "err", err)
		}
	}
	return p.Store.GetRequest(ctx, req.ID)
}

// ErrPending is returned by GatedCatalog.Promote when the promotion went to review instead.
var ErrPending = errors.New("approval: promotion pending review in the target feed")

// GatedCatalog routes Catalog.Promote through Promotions, for callers that only know core.Catalog
// (the auto-promotion job). A pending promotion surfaces as ErrPending wrapped in core.ErrNotApproved.
type GatedCatalog struct {
	core.Catalog
	Promotions *Promotions
}

func (g GatedCatalog) Promote(ctx context.Context, d core.Decision) (core.Decision, error) {
	res, err := g.Promotions.Promote(ctx, d)
	if err != nil {
		return core.Decision{}, err
	}
	if res.Pending != nil {
		return core.Decision{}, fmt.Errorf("%w: %w (request %d)", core.ErrNotApproved, ErrPending, res.Pending.ID)
	}
	return *res.Decision, nil
}

func (p *Promotions) now() time.Time {
	if p.Now != nil {
		return p.Now().UTC()
	}
	return time.Now().UTC()
}

func (p *Promotions) log() *slog.Logger {
	if p.Log != nil {
		return p.Log
	}
	return slog.Default()
}
