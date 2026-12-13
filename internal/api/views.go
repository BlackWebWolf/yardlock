package api

import (
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/BlackWebWolf/yardlock/internal/core"
)

func isNotFound(err error) bool { return errors.Is(err, core.ErrNotFound) }

func orEmpty[T any](s []T) []T {
	if s == nil {
		return []T{}
	}
	return s
}

func nullTime(t *time.Time) any {
	if t == nil {
		return nil
	}
	return t.UTC()
}

// principalView: the catalog stores only the subject for requesters and comment authors, so the kind is inferred from its prefix.
func principalView(p core.Principal) map[string]any {
	kind := p.Kind
	if kind == "" {
		switch {
		case strings.HasPrefix(p.Subject, "gitlab:"), strings.HasPrefix(p.Subject, "github:repo/"):
			kind = core.PrincipalPipeline
		case strings.HasPrefix(p.Subject, "system:"):
			kind = core.PrincipalSystem
		case strings.HasPrefix(p.Subject, "token:"):
			kind = core.PrincipalToken
		default:
			kind = core.PrincipalUser
		}
	}
	out := map[string]any{"subject": p.Subject, "kind": string(kind)}
	if p.Display != "" {
		out["display"] = p.Display
	}
	return out
}

func versionView(v core.Version) map[string]any {
	out := map[string]any{
		"id": v.ID, "format": string(v.Ref.Format), "package": v.Ref.Name, "version": v.Name,
		"digest": nil, "size": nil, "upstream_published_at": nullTime(v.UpstreamPublishedAt),
		"state": string(v.State), "state_changed_at": v.StateChangedAt.UTC(), "expires_at": nullTime(v.ExpiresAt),
	}
	if v.Digest != "" {
		out["digest"], out["size"] = string(v.Digest), v.Size
	}
	return out
}

func outcomeView(o *core.Outcome) any {
	if o == nil {
		return nil
	}
	return map[string]any{"kind": string(o.Kind), "until": nullTime(o.Until), "expires_at": nullTime(o.ExpiresAt),
		"reasons": orEmpty(o.Reasons), "rule_ids": orEmpty(o.RuleIDs)}
}

func decisionView(d core.Decision) map[string]any {
	out := map[string]any{
		"id": d.ID, "request_item_id": nil, "version_id": d.VersionID, "kind": string(d.Kind),
		"decider": principalView(d.Decider), "feeds": orEmpty(d.Feeds), "source_feed": nil,
		"reason": d.Reason, "expires_at": nullTime(d.ExpiresAt), "decided_at": d.DecidedAt.UTC(),
	}
	if d.RequestItemID != 0 {
		out["request_item_id"] = d.RequestItemID
	}
	if d.SourceFeed != "" {
		out["source_feed"] = d.SourceFeed
	}
	return out
}

func commentView(c core.Comment) map[string]any {
	return map[string]any{"id": c.ID, "author": principalView(c.Author), "body": c.Body, "created_at": c.CreatedAt.UTC()}
}

func (a *API) scanView(s core.ScanVerdict) map[string]any {
	findings := make([]map[string]any, 0, len(s.Findings))
	for _, f := range s.Findings {
		m := map[string]any{"id": f.ID, "severity": f.Severity.String()}
		for k, v := range map[string]string{"title": f.Title, "description": f.Description, "location": f.Location,
			"fixed_in": f.FixedIn, "url": f.URL} {
			if v != "" {
				m[k] = v
			}
		}
		findings = append(findings, m)
	}
	out := map[string]any{
		"version_id": s.VersionID, "digest": nil, "scanner": s.Scanner, "status": string(s.Status), "summary": s.Summary,
		"findings": findings, "started_at": s.StartedAt.UTC(), "finished_at": s.FinishedAt.UTC(),
		"key_id": nil, "signed_at": nil, "signature": nil,
	}
	if s.Digest != "" {
		out["digest"] = string(s.Digest)
	}
	if len(s.Signature) > 0 {
		out["key_id"], out["signed_at"], out["signature"] = s.KeyID, s.SignedAt.UTC(), s.Signature
		if a.verify != nil {
			out["signature_valid"] = a.verify(s)
		}
	}
	return out
}

func (a *API) requestView(r *http.Request, req core.Request, detail bool) (map[string]any, error) {
	ctx := r.Context()
	items := make([]map[string]any, 0, len(req.Items))
	itemIDs := map[core.ID]bool{}
	scans := []map[string]any{}
	decisions := []map[string]any{}
	for _, it := range req.Items {
		itemIDs[it.ID] = true
	}
	en := a.enricher(ctx)
	vids := make([]core.ID, len(req.Items))
	for i, it := range req.Items {
		vids[i] = it.VersionID
	}
	if err := en.preload(vids); err != nil {
		return nil, err
	}
	// A chain request has one item per version and step; the latest step says where the version stands.
	latest := map[core.ID]int{}
	var order []core.ID
	for i, it := range req.Items {
		if _, ok := latest[it.VersionID]; !ok {
			order = append(order, it.VersionID)
		}
		latest[it.VersionID] = i
	}
	now := make([]core.ItemNow, 0, len(order))
	seen := map[core.ID]bool{}
	for i, it := range req.Items {
		v, err := a.cat.GetVersionByID(ctx, it.VersionID)
		if err != nil {
			return nil, err
		}
		if latest[it.VersionID] == i {
			now = append(now, core.ItemNow{Status: it.Status, VersionState: v.State})
		}
		vv, err := en.version(v)
		if err != nil {
			return nil, err
		}
		items = append(items, map[string]any{"id": it.ID, "status": string(it.Status), "version": vv, "outcome": outcomeView(it.Outcome),
			"feed": nullString(it.Feed)})
		if !detail || seen[v.ID] {
			continue
		}
		seen[v.ID] = true
		ss, err := a.cat.ListScans(ctx, v.ID)
		if err != nil {
			return nil, err
		}
		for _, s := range ss {
			scans = append(scans, a.scanView(s))
		}
		ds, err := a.cat.ListDecisions(ctx, v.ID)
		if err != nil {
			return nil, err
		}
		for _, d := range ds {
			if itemIDs[d.RequestItemID] {
				decisions = append(decisions, decisionView(d))
			}
		}
	}
	out := map[string]any{
		"id": req.ID, "requester": principalView(req.Requester), "feeds": orEmpty(req.Feeds), "status": string(req.Status),
		"items": items, "created_at": req.CreatedAt.UTC(), "updated_at": req.UpdatedAt.UTC(),
		"outcome_summary": outcomeSummaryView(core.SummariseOutcome(req.Status, now)), "target": nullString(req.Target),
	}
	if req.Target != "" {
		chains, err := a.chainsView(r, req, order)
		if err != nil {
			return nil, err
		}
		out["chains"] = chains
	}
	if req.Reason != "" {
		out["reason"] = req.Reason
	}
	kind := req.Kind
	if kind == "" {
		kind = core.RequestNormal
	}
	out["kind"], out["expires_at"] = string(kind), nullTime(req.ExpiresAt)
	if detail {
		cs, err := a.cat.ListComments(ctx, req.ID)
		if err != nil {
			return nil, err
		}
		comments := make([]map[string]any, 0, len(cs))
		for _, c := range cs {
			comments = append(comments, commentView(c))
		}
		out["scans"], out["decisions"], out["comments"] = scans, decisions, comments
	}
	return out, nil
}

func outcomeSummaryView(s core.OutcomeSummary) map[string]any {
	return map[string]any{"state": string(s.State), "total": s.Total, "approved": s.Approved, "rejected": s.Rejected,
		"pending": s.Pending, "revoked": s.Revoked, "lapsed": s.Lapsed}
}

// chainsView shows, per version of a chain request, where it stands in each feed of the chain (ChainStep).
func (a *API) chainsView(r *http.Request, req core.Request, order []core.ID) ([]map[string]any, error) {
	ctx := r.Context()
	feeds, err := a.cat.ListFeeds(ctx)
	if err != nil {
		return nil, err
	}
	groups := map[string][]string{}
	for _, f := range feeds {
		groups[f.Name] = orEmpty(f.ApproverGroups)
	}
	out := make([]map[string]any, 0, len(order))
	for _, vid := range order {
		v, err := a.cat.GetVersionByID(ctx, vid)
		if err != nil {
			return nil, err
		}
		aps, err := a.cat.FeedApprovals(ctx, vid)
		if err != nil {
			return nil, err
		}
		active := map[string]bool{}
		for _, ap := range aps {
			if ap.Active() && v.Approved(a.now()) {
				active[ap.FeedName] = true
			}
		}
		step := map[string]core.RequestItem{}
		for _, it := range req.Items {
			if it.VersionID == vid && it.Feed != "" {
				step[it.Feed] = it
			}
		}
		steps := make([]map[string]any, 0, len(req.Feeds))
		stopped := false
		for _, f := range req.Feeds {
			s := map[string]any{"feed": f, "item_id": nil, "until": nil, "approver_groups": groups[f]}
			it, ok := step[f]
			if ok {
				s["item_id"] = it.ID
			}
			switch {
			case stopped:
				s["state"] = "stopped"
			case ok && it.Status == core.ItemApproved:
				s["state"] = "approved"
			case ok && it.Status == core.ItemRejected:
				s["state"], stopped = "rejected", true
			case ok && it.Outcome != nil && it.Outcome.Kind == core.OutcomeHold:
				s["state"], s["until"] = "held", nullTime(it.Outcome.Until)
			case ok && it.Outcome != nil && it.Outcome.Kind == core.OutcomeNeedsReview:
				s["state"] = "in_review"
			case ok:
				s["state"] = "evaluating"
			case active[f]:
				s["state"] = "approved"
			default:
				s["state"] = "waiting"
			}
			steps = append(steps, s)
		}
		out = append(out, map[string]any{"version_id": vid, "steps": steps})
	}
	return out, nil
}
