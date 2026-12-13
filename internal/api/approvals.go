package api

import (
	"context"
	"net/http"
	"slices"

	"github.com/BlackWebWolf/yardlock/internal/catalog"
	"github.com/BlackWebWolf/yardlock/internal/core"
)

// Queries are the read models behind /requests?feed=, /approvals/queue and /approvals/promotable.
// *catalog.Catalog implements them; core.Catalog stays unchanged.
type Queries interface {
	ListRequestsByFeed(ctx context.Context, feed string, f core.RequestFilter) ([]core.Request, string, error)
	ApprovalQueue(ctx context.Context, q catalog.QueueQuery) ([]catalog.QueueEntry, string, error)
	Promotable(ctx context.Context, q catalog.PromotableQuery) ([]catalog.PromotableEntry, error)
}

var errNoQueries = &apiError{http.StatusNotImplemented, "internal", "read models are not available on this catalog"}

// approverFeeds lists the names of feeds the principal approves, sorted.
func approverFeeds(p core.Principal, feeds []core.Feed) []string {
	var out []string
	for _, f := range feeds {
		if isApprover(p, f) {
			out = append(out, f.Name)
		}
	}
	slices.Sort(out)
	return out
}

func (a *API) approvalQueue(w http.ResponseWriter, r *http.Request) {
	p, err := principal(r)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	page, err := parsePage(r)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	if a.queries == nil {
		a.fail(w, r, errNoQueries)
		return
	}
	ctx := r.Context()
	feeds, err := a.cat.ListFeeds(ctx)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	mine := approverFeeds(p, feeds)
	// Pipelines never decide (see decide), so their queue is empty like that of any non-approver.
	if p.Kind == core.PrincipalPipeline {
		mine = nil
	}
	entries, next, err := a.queries.ApprovalQueue(ctx, catalog.QueueQuery{Feeds: mine, ExcludeRequester: p.Subject,
		ExcludeEmails: p.Kind == core.PrincipalUser, Page: page})
	if err != nil {
		a.fail(w, r, err)
		return
	}
	en := a.enricher(ctx)
	items := make([]map[string]any, 0, len(entries))
	for _, e := range entries {
		v, err := a.cat.GetVersionByID(ctx, e.Item.VersionID)
		if err != nil {
			a.fail(w, r, err)
			return
		}
		vv, err := en.version(v)
		if err != nil {
			a.fail(w, r, err)
			return
		}
		if vv["scan"], err = a.latestScan(ctx, v.ID); err != nil {
			a.fail(w, r, err)
			return
		}
		qi := map[string]any{
			"request_id": e.Request.ID, "requester": principalView(e.Request.Requester), "kind": string(kindOrNormal(e.Request.Kind)),
			"feeds": orEmpty(e.Request.ItemFeeds(e.Item)), "expires_at": nullTime(e.Request.ExpiresAt), "created_at": e.Request.CreatedAt.UTC(),
			"target": nullString(e.Request.Target),
			"item": map[string]any{"id": e.Item.ID, "status": string(e.Item.Status), "version": vv, "outcome": outcomeView(e.Item.Outcome),
				"feed": nullString(e.Item.Feed)},
		}
		if e.Request.Reason != "" {
			qi["reason"] = e.Request.Reason
		}
		items = append(items, qi)
	}
	pageResponse(w, items, next)
}

func (a *API) latestScan(ctx context.Context, id core.ID) (any, error) {
	scans, err := a.cat.ListScans(ctx, id)
	if err != nil {
		return nil, err
	}
	return scanSummary(scans), nil
}

func kindOrNormal(k core.RequestKind) core.RequestKind {
	if k == "" {
		return core.RequestNormal
	}
	return k
}

func (a *API) promotable(w http.ResponseWriter, r *http.Request) {
	p, err := principal(r)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	limit, err := limitParam(r)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	name := r.URL.Query().Get("feed")
	if name == "" {
		a.fail(w, r, badRequest("feed is required"))
		return
	}
	if a.queries == nil {
		a.fail(w, r, errNoQueries)
		return
	}
	ctx := r.Context()
	feeds, err := a.cat.ListFeeds(ctx)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	i := slices.IndexFunc(feeds, func(f core.Feed) bool { return f.Name == name })
	if i < 0 {
		a.fail(w, r, core.ErrNotFound)
		return
	}
	target := feeds[i]
	if err := requireApprover(p, []core.Feed{target}); err != nil {
		a.fail(w, r, err)
		return
	}
	if target.PromotesFrom == nil {
		a.fail(w, r, badRequest("feed "+target.Name+" has no promotes_from"))
		return
	}
	src := feedNames(feeds)[*target.PromotesFrom]
	if src == "" {
		a.fail(w, r, badRequest("feed "+target.Name+" promotes from an unknown feed"))
		return
	}
	entries, err := a.queries.Promotable(ctx, catalog.PromotableQuery{Source: src, Target: target.Name, Now: a.now().UTC(), Limit: limit})
	if err != nil {
		a.fail(w, r, err)
		return
	}
	en := a.enricher(ctx)
	ids := make([]core.ID, len(entries))
	for i, e := range entries {
		ids[i] = e.Version.ID
	}
	if err := en.preload(ids); err != nil {
		a.fail(w, r, err)
		return
	}
	items := make([]map[string]any, 0, len(entries))
	for _, e := range entries {
		vv, err := en.version(e.Version)
		if err != nil {
			a.fail(w, r, err)
			return
		}
		if vv["scan"], err = a.latestScan(ctx, e.Version.ID); err != nil {
			a.fail(w, r, err)
			return
		}
		items = append(items, map[string]any{"version": vv, "source_feed": src, "in_source_since": e.InSourceSince.UTC()})
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}
