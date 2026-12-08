package api

import (
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/BlackWebWolf/yardlock/internal/core"
)

type createBody struct {
	Items []struct {
		Format  core.Format `json:"format"`
		Package string      `json:"package"`
		Version string      `json:"version"`
	} `json:"items"`
	Feeds  []string `json:"feeds"`
	Reason string   `json:"reason"`
}

func (a *API) createRequest(w http.ResponseWriter, r *http.Request) {
	p, err := principal(r)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	var b createBody
	if err := decodeBody(w, r, &b); err != nil {
		a.fail(w, r, err)
		return
	}
	if n := len(b.Items); n < 1 || n > maxLimit {
		a.fail(w, r, badRequest("items must hold 1 to 500 entries"))
		return
	}
	if len(b.Feeds) < 1 {
		a.fail(w, r, badRequest("feeds must not be empty"))
		return
	}
	if len([]rune(b.Reason)) > 4000 {
		a.fail(w, r, badRequest("reason is longer than 4000 characters"))
		return
	}
	feeds, err := a.cat.ListFeeds(r.Context())
	if err != nil {
		a.fail(w, r, err)
		return
	}
	for _, f := range b.Feeds {
		if !slices.ContainsFunc(feeds, func(x core.Feed) bool { return x.Name == f }) {
			a.fail(w, r, badRequest("unknown feed "+f))
			return
		}
	}
	req := core.Request{Requester: core.Principal{Subject: p.Subject, Display: p.Display, Kind: p.Kind},
		Reason: b.Reason, Feeds: slices.Compact(slices.Sorted(slices.Values(b.Feeds)))}
	seen := map[core.ID]bool{}
	for i, it := range b.Items {
		if !it.Format.Valid() || it.Package == "" || it.Version == "" {
			a.fail(w, r, badRequest(fmt.Sprintf("items[%d]: format, package and version are required", i)))
			return
		}
		v, err := a.resolve(r, core.VersionKey{Ref: core.PackageRef{Format: it.Format, Name: it.Package}, Version: it.Version})
		if err != nil {
			a.fail(w, r, err)
			return
		}
		if seen[v.ID] {
			a.fail(w, r, badRequest(fmt.Sprintf("items[%d]: duplicate version", i)))
			return
		}
		seen[v.ID] = true
		req.Items = append(req.Items, core.RequestItem{VersionID: v.ID, Key: core.VersionKey{Ref: v.Ref, Version: v.Name}})
	}
	created, err := a.cat.CreateRequest(r.Context(), req)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	if err := a.hooks.OnRequestCreated(r.Context(), created); err != nil {
		a.log.ErrorContext(r.Context(), "OnRequestCreated hook", "request", created.ID, "err", err)
	}
	a.respondRequest(w, r, http.StatusCreated, created, false)
}

// resolve finds a version by name; for OCI a tag alias is accepted.
func (a *API) resolve(r *http.Request, k core.VersionKey) (core.Version, error) {
	v, err := a.cat.GetVersion(r.Context(), k)
	if err == nil || k.Ref.Format != core.FormatOCI || !isNotFound(err) {
		return v, err
	}
	pkg, err := a.cat.GetPackage(r.Context(), k.Ref)
	if err != nil {
		return core.Version{}, err
	}
	return a.cat.ResolveAlias(r.Context(), pkg.ID, k.Version)
}

func (a *API) listRequests(w http.ResponseWriter, r *http.Request) {
	p, err := principal(r)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	q := r.URL.Query()
	f := core.RequestFilter{Requester: q.Get("requester"), Page: core.Page{Limit: defaultLimit, Cursor: q.Get("cursor")}}
	if f.Requester == "me" {
		f.Requester = p.Subject
	}
	if s := q.Get("limit"); s != "" {
		n, err := strconv.Atoi(s)
		if err != nil || n < 1 || n > maxLimit {
			a.fail(w, r, badRequest("limit must be 1 to 500"))
			return
		}
		f.Page.Limit = n
	}
	for _, s := range q["status"] {
		for _, st := range strings.Split(s, ",") {
			if !validStatus(core.RequestStatus(st)) {
				a.fail(w, r, badRequest("unknown status "+st))
				return
			}
			f.Statuses = append(f.Statuses, core.RequestStatus(st))
		}
	}
	reqs, next, err := a.cat.ListRequests(r.Context(), f)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	items := make([]any, 0, len(reqs))
	for _, req := range reqs {
		v, err := a.requestView(r, req, false)
		if err != nil {
			a.fail(w, r, err)
			return
		}
		items = append(items, v)
	}
	out := map[string]any{"items": items}
	if next != "" {
		out["next_cursor"] = next
	}
	writeJSON(w, http.StatusOK, out)
}

func validStatus(s core.RequestStatus) bool {
	switch s {
	case core.RequestOpen, core.RequestScanning, core.RequestReview, core.RequestDecided, core.RequestCancelled:
		return true
	}
	return false
}

func (a *API) getRequest(w http.ResponseWriter, r *http.Request) {
	if _, err := principal(r); err != nil {
		a.fail(w, r, err)
		return
	}
	id, err := pathID(r)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	req, err := a.cat.GetRequest(r.Context(), id)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	a.respondRequest(w, r, http.StatusOK, req, true)
}

func (a *API) respondRequest(w http.ResponseWriter, r *http.Request, status int, req core.Request, detail bool) {
	v, err := a.requestView(r, req, detail)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	writeJSON(w, status, v)
}

func (a *API) addComment(w http.ResponseWriter, r *http.Request) {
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
	var b struct {
		Body string `json:"body"`
	}
	if err := decodeBody(w, r, &b); err != nil {
		a.fail(w, r, err)
		return
	}
	if n := len([]rune(b.Body)); n < 1 || n > 10000 {
		a.fail(w, r, badRequest("body must be 1 to 10000 characters"))
		return
	}
	if _, err := a.cat.GetRequest(r.Context(), id); err != nil {
		a.fail(w, r, err)
		return
	}
	c, err := a.cat.AddComment(r.Context(), core.Comment{RequestID: id, Author: p, Body: b.Body})
	if err != nil {
		a.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusCreated, commentView(c))
}

func (a *API) promote(w http.ResponseWriter, r *http.Request) {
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
	var b struct {
		Feed   string `json:"feed"`
		Reason string `json:"reason"`
	}
	if err := decodeBody(w, r, &b); err != nil {
		a.fail(w, r, err)
		return
	}
	if b.Feed == "" || len([]rune(b.Reason)) > 4000 {
		a.fail(w, r, badRequest("feed is required and reason at most 4000 characters"))
		return
	}
	feeds, err := a.cat.ListFeeds(r.Context())
	if err != nil {
		a.fail(w, r, err)
		return
	}
	i := slices.IndexFunc(feeds, func(f core.Feed) bool { return f.Name == b.Feed })
	if i < 0 {
		a.fail(w, r, badRequest("unknown feed "+b.Feed))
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
	j := slices.IndexFunc(feeds, func(f core.Feed) bool { return f.ID == *target.PromotesFrom })
	if j < 0 {
		a.fail(w, r, fmt.Errorf("feed %s promotes from unknown feed %d", target.Name, *target.PromotesFrom))
		return
	}
	v, err := a.cat.GetVersionByID(r.Context(), id)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	d, err := a.cat.Promote(r.Context(), core.Decision{VersionID: id, Kind: core.DecisionPromotion, Decider: p,
		Feeds: []string{target.Name}, SourceFeed: feeds[j].Name, Reason: b.Reason, DecidedAt: a.now().UTC()})
	if err != nil {
		a.fail(w, r, err)
		return
	}
	a.fireDecision(r, DecisionEvent{Decision: d, Version: v})
	writeJSON(w, http.StatusOK, decisionView(d))
}

func (a *API) fireDecision(r *http.Request, e DecisionEvent) {
	if err := a.hooks.OnDecision(r.Context(), e); err != nil {
		a.log.ErrorContext(r.Context(), "OnDecision hook", "decision", e.Decision.ID, "err", err)
	}
}

type decideBody struct {
	Kind      string     `json:"kind"`
	ItemIDs   []int64    `json:"item_ids"`
	Feeds     []string   `json:"feeds"`
	ExpiresAt *time.Time `json:"expires_at"`
	Reason    string     `json:"reason"`
}

func (a *API) decide(w http.ResponseWriter, r *http.Request) {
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
	var b decideBody
	if err := decodeBody(w, r, &b); err != nil {
		a.fail(w, r, err)
		return
	}
	kind := core.DecisionKind(b.Kind)
	if (kind != core.DecisionApprove && kind != core.DecisionReject) || b.Reason == "" {
		a.fail(w, r, badRequest("kind must be approve or reject and reason is required"))
		return
	}
	now := a.now().UTC()
	if b.ExpiresAt != nil && (kind != core.DecisionApprove || !b.ExpiresAt.After(now)) {
		a.fail(w, r, badRequest("expires_at applies to approve and must be in the future"))
		return
	}
	if p.Kind == core.PrincipalPipeline {
		a.fail(w, r, forbidden("pipelines cannot decide requests"))
		return
	}
	req, err := a.cat.GetRequest(r.Context(), id)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	if req.Requester.Subject == p.Subject {
		a.fail(w, r, core.ErrSelfApproval)
		return
	}
	scope := req.Feeds
	if len(b.Feeds) > 0 {
		for _, f := range b.Feeds {
			if !slices.Contains(req.Feeds, f) {
				a.fail(w, r, badRequest("feed "+f+" is not in the request"))
				return
			}
		}
		scope = slices.Compact(slices.Sorted(slices.Values(b.Feeds)))
	}
	all, err := a.cat.ListFeeds(r.Context())
	if err != nil {
		a.fail(w, r, err)
		return
	}
	var scoped []core.Feed
	for _, f := range all {
		if slices.Contains(scope, f.Name) {
			scoped = append(scoped, f)
		}
	}
	if err := requireApprover(p, scoped); err != nil {
		a.fail(w, r, err)
		return
	}
	items, err := selectItems(req, b.ItemIDs)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	versions := make([]core.Version, len(items))
	for i, it := range items {
		if versions[i], err = a.cat.GetVersionByID(r.Context(), it.VersionID); err != nil {
			a.fail(w, r, err)
			return
		}
		if err := decidable(kind, it, versions[i]); err != nil {
			a.fail(w, r, err)
			return
		}
	}
	for i, it := range items {
		d, err := a.decideItem(r, p, kind, it, versions[i], scope, b, now)
		if err != nil {
			a.fail(w, r, err)
			return
		}
		cur := req
		a.fireDecision(r, DecisionEvent{Decision: d, Version: versions[i], Request: &cur, Item: it})
	}
	if err := a.closeIfDecided(r, id); err != nil {
		a.fail(w, r, err)
		return
	}
	out, err := a.cat.GetRequest(r.Context(), id)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	a.respondRequest(w, r, http.StatusOK, out, true)
}

func selectItems(req core.Request, ids []int64) ([]core.RequestItem, error) {
	if len(ids) == 0 {
		var out []core.RequestItem
		for _, it := range req.Items {
			if it.Status == core.ItemPending {
				out = append(out, it)
			}
		}
		if len(out) == 0 {
			return nil, conflict("request has no undecided items")
		}
		return out, nil
	}
	var out []core.RequestItem
	seen := map[int64]bool{}
	for _, id := range ids {
		i := slices.IndexFunc(req.Items, func(it core.RequestItem) bool { return int64(it.ID) == id })
		if i < 0 {
			return nil, badRequest(fmt.Sprintf("item %d is not part of the request", id))
		}
		if seen[id] {
			continue
		}
		seen[id] = true
		out = append(out, req.Items[i])
	}
	return out, nil
}

func decidable(kind core.DecisionKind, it core.RequestItem, v core.Version) error {
	if it.Status != core.ItemPending {
		return conflict(fmt.Sprintf("item %d is already %s", it.ID, it.Status))
	}
	switch {
	case v.State == core.StateNeedsReview:
		return nil
	case v.State == core.StateApproved && kind == core.DecisionApprove:
		return nil
	}
	return conflict(fmt.Sprintf("item %d: version is %s, not decidable as %s", it.ID, v.State, kind))
}

func (a *API) decideItem(r *http.Request, p core.Principal, kind core.DecisionKind, it core.RequestItem, v core.Version,
	scope []string, b decideBody, now time.Time) (core.Decision, error) {
	ctx := r.Context()
	d := core.Decision{RequestItemID: it.ID, VersionID: v.ID, Kind: kind, Decider: p, Reason: b.Reason, DecidedAt: now}
	if kind == core.DecisionApprove {
		d.Feeds, d.ExpiresAt = scope, b.ExpiresAt
	}
	d, err := a.cat.RecordDecision(ctx, d)
	if err != nil {
		return d, err
	}
	to := core.StateRejected
	if kind == core.DecisionApprove {
		to = core.StateApproved
	}
	if v.State != to {
		if _, err := a.cat.Transition(ctx, core.TransitionInput{VersionID: v.ID, From: v.State, To: to, Actor: p, Reason: b.Reason}); err != nil {
			return d, err
		}
	}
	if kind == core.DecisionApprove {
		for _, name := range scope {
			f, err := a.cat.GetFeed(ctx, name)
			if err != nil {
				return d, err
			}
			if err := a.cat.ApproveInFeed(ctx, core.FeedApproval{FeedID: f.ID, VersionID: v.ID, DecisionID: d.ID, ApprovedAt: now}); err != nil {
				return d, err
			}
		}
	}
	return d, nil
}

func (a *API) closeIfDecided(r *http.Request, id core.ID) error {
	req, err := a.cat.GetRequest(r.Context(), id)
	if err != nil {
		return err
	}
	if req.Status == core.RequestDecided || slices.ContainsFunc(req.Items, func(it core.RequestItem) bool { return it.Status == core.ItemPending }) {
		return nil
	}
	return a.cat.SetRequestStatus(r.Context(), id, core.RequestDecided)
}
