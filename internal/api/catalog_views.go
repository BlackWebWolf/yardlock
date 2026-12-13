package api

import (
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/go-chi/chi/v5"

	"github.com/BlackWebWolf/yardlock/internal/core"
)

func parsePage(r *http.Request) (core.Page, error) {
	q := r.URL.Query()
	p := core.Page{Limit: defaultLimit, Cursor: q.Get("cursor")}
	if s := q.Get("limit"); s != "" {
		n, err := strconv.Atoi(s)
		if err != nil || n < 1 || n > maxLimit {
			return p, badRequest("limit must be 1 to 500")
		}
		p.Limit = n
	}
	return p, nil
}

func packageView(p core.Package) map[string]any {
	return map[string]any{"id": p.ID, "format": string(p.Ref.Format), "name": p.Ref.Name, "upstream": p.Upstream,
		"created_at": p.CreatedAt.UTC()}
}

func pageResponse(w http.ResponseWriter, items any, next string) {
	out := map[string]any{"items": items}
	if next != "" {
		out["next_cursor"] = next
	}
	writeJSON(w, http.StatusOK, out)
}

func (a *API) searchPackages(w http.ResponseWriter, r *http.Request) {
	if _, err := principal(r); err != nil {
		a.fail(w, r, err)
		return
	}
	page, err := parsePage(r)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	q := r.URL.Query()
	f := core.PackageFilter{Query: q.Get("q"), Format: core.Format(q.Get("format")), Page: page}
	if f.Format != "" && !f.Format.Valid() {
		a.fail(w, r, badRequest("unknown format "+string(f.Format)))
		return
	}
	pkgs, next, err := a.cat.SearchPackages(r.Context(), f)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	items := make([]map[string]any, 0, len(pkgs))
	for _, p := range pkgs {
		items = append(items, packageView(p))
	}
	pageResponse(w, items, next)
}

func packageRef(r *http.Request) (core.PackageRef, error) {
	format := core.Format(chi.URLParam(r, "format"))
	name, err := url.PathUnescape(chi.URLParam(r, "name"))
	if err != nil || name == "" || !format.Valid() {
		return core.PackageRef{}, badRequest("invalid format or package name")
	}
	return core.PackageRef{Format: format, Name: name}, nil
}

func (a *API) getPackage(w http.ResponseWriter, r *http.Request) {
	if _, err := principal(r); err != nil {
		a.fail(w, r, err)
		return
	}
	ref, err := packageRef(r)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	p, err := a.cat.GetPackage(r.Context(), ref)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, packageView(p))
}

func (a *API) listPackageVersions(w http.ResponseWriter, r *http.Request) {
	p, err := principal(r)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	ref, err := packageRef(r)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	page, err := parsePage(r)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	f := core.VersionFilter{Feed: r.URL.Query().Get("feed"), Page: page, ExcludeChildren: true}
	switch r.URL.Query().Get("include_children") {
	case "", "false":
	case "true":
		f.ExcludeChildren = false
	default:
		a.fail(w, r, badRequest("include_children must be true or false"))
		return
	}
	for _, s := range r.URL.Query()["state"] {
		for _, st := range strings.Split(s, ",") {
			if !core.VersionState(st).Valid() {
				a.fail(w, r, badRequest("unknown state "+st))
				return
			}
			f.States = append(f.States, core.VersionState(st))
		}
	}
	ctx := r.Context()
	pkg, err := a.cat.GetPackage(ctx, ref)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	if f.Feed != "" {
		if _, err := a.cat.GetFeed(ctx, f.Feed); err != nil {
			a.fail(w, r, err)
			return
		}
	}
	f.PackageID = pkg.ID
	vs, next, err := a.cat.ListVersions(ctx, f)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	en := a.enricher(ctx)
	ids := make([]core.ID, len(vs))
	for i, v := range vs {
		ids[i] = v.ID
	}
	if err := en.preload(ids); err != nil {
		a.fail(w, r, err)
		return
	}
	feeds, err := a.cat.ListFeeds(ctx)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	items := make([]map[string]any, 0, len(vs))
	for _, v := range vs {
		m, err := en.version(v)
		if err != nil {
			a.fail(w, r, err)
			return
		}
		m["actions"] = a.actions(r, p, v, feeds, en.aps[v.ID])
		scans, err := a.cat.ListScans(ctx, v.ID)
		if err != nil {
			a.fail(w, r, err)
			return
		}
		m["scan"] = scanSummary(scans)
		items = append(items, m)
	}
	pageResponse(w, items, next)
}

// scanSummary condenses the most recently finished verdict; nil when the version was never scanned.
func scanSummary(scans []core.ScanVerdict) any {
	if len(scans) == 0 {
		return nil
	}
	s := slices.MaxFunc(scans, func(a, b core.ScanVerdict) int { return a.FinishedAt.Compare(b.FinishedAt) })
	return map[string]any{"scanner": s.Scanner, "status": string(s.Status), "summary": s.Summary,
		"findings": len(s.Findings), "max_severity": s.MaxSeverity().String(), "finished_at": s.FinishedAt.UTC()}
}

func feedNames(feeds []core.Feed) map[core.ID]string {
	m := make(map[core.ID]string, len(feeds))
	for _, f := range feeds {
		m[f.ID] = f.Name
	}
	return m
}

func (a *API) feedView(f core.Feed, names map[core.ID]string) map[string]any {
	mode := f.PromotionMode
	if mode == "" {
		mode = core.PromotionManual
	}
	out := map[string]any{
		"id": f.ID, "name": f.Name, "min_release_age_seconds": int64(f.MinReleaseAge.Seconds()),
		"default_approval_ttl_seconds": nil, "promotes_from": nil, "promotion_mode": string(mode),
		"promotion_min_age_seconds": int64(f.PromotionMinAge.Seconds()), "approver_groups": orEmpty(f.ApproverGroups),
		"created_at": f.CreatedAt.UTC(), "require_protected_ref": slices.Contains(a.protectedRefFeeds, f.Name),
		"monitor": map[string]any{"notify_at": core.MonitorLevel(f.Monitor.NotifyAt), "revoke_at": core.MonitorLevel(f.Monitor.RevokeAt),
			"revoke_after_seconds": int64(f.Monitor.RevokeAfter.Seconds())},
	}
	if f.DefaultApprovalTTL > 0 {
		out["default_approval_ttl_seconds"] = int64(f.DefaultApprovalTTL.Seconds())
	}
	if f.PromotesFrom != nil {
		if n, ok := names[*f.PromotesFrom]; ok {
			out["promotes_from"] = n
		}
	}
	return out
}

func (a *API) listFeeds(w http.ResponseWriter, r *http.Request) {
	if _, err := principal(r); err != nil {
		a.fail(w, r, err)
		return
	}
	feeds, err := a.cat.ListFeeds(r.Context())
	if err != nil {
		a.fail(w, r, err)
		return
	}
	names := feedNames(feeds)
	items := make([]map[string]any, 0, len(feeds))
	for _, f := range feeds {
		items = append(items, a.feedView(f, names))
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (a *API) getFeed(w http.ResponseWriter, r *http.Request) {
	if _, err := principal(r); err != nil {
		a.fail(w, r, err)
		return
	}
	f, err := a.cat.GetFeed(r.Context(), chi.URLParam(r, "feed"))
	if err != nil {
		a.fail(w, r, err)
		return
	}
	feeds, err := a.cat.ListFeeds(r.Context())
	if err != nil {
		a.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, a.feedView(f, feedNames(feeds)))
}

// revoke runs decision, transition and feed closing in one catalog transaction.
func (a *API) revoke(w http.ResponseWriter, r *http.Request) {
	p, err := principal(r)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	id, err := pathID(r)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	if p.Kind == core.PrincipalPipeline {
		a.fail(w, r, forbidden("pipelines cannot revoke versions"))
		return
	}
	var b struct {
		Reason string `json:"reason"`
	}
	if err := decodeBody(w, r, &b); err != nil {
		a.fail(w, r, err)
		return
	}
	if strings.TrimSpace(b.Reason) == "" || len([]rune(b.Reason)) > 4000 {
		a.fail(w, r, badRequest("reason is required and at most 4000 characters"))
		return
	}
	ctx := r.Context()
	v, err := a.cat.GetVersionByID(ctx, id)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	if v.State != core.StateApproved {
		a.fail(w, r, &apiError{http.StatusConflict, "invalid_transition", fmt.Sprintf("version is %s, only approved versions can be revoked", v.State)})
		return
	}
	aps, err := a.cat.FeedApprovals(ctx, id)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	var active []core.Feed
	for _, ap := range aps {
		if !ap.Active() {
			continue
		}
		f, err := a.cat.GetFeed(ctx, ap.FeedName)
		if err != nil {
			a.fail(w, r, err)
			return
		}
		active = append(active, f)
	}
	if len(active) == 0 {
		a.fail(w, r, &apiError{http.StatusConflict, "not_approved", "version has no active feed approval"})
		return
	}
	if !a.isRevoker(p) {
		if err := requireApprover(p, active); err != nil {
			a.fail(w, r, err)
			return
		}
	}
	names := make([]string, len(active))
	for i, f := range active {
		names[i] = f.Name
	}
	res, err := a.flow.Revoke(ctx, core.RevokeInput{VersionID: id, Actor: p, Reason: b.Reason, At: a.now().UTC()})
	if err != nil {
		a.fail(w, r, err)
		return
	}
	d, nv := res.Decision, res.Version
	a.fireDecision(r, core.DecisionEvent{Decision: d, Version: nv})
	out, err := a.enricher(ctx).version(nv)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}
