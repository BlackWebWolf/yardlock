package api

import (
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/BlackWebWolf/yardlock/internal/approval"
	"github.com/BlackWebWolf/yardlock/internal/core"
	"github.com/BlackWebWolf/yardlock/internal/lockfile"
)

type createBody struct {
	Items []struct {
		Format  core.Format `json:"format"`
		Package string      `json:"package"`
		Version string      `json:"version"`
	} `json:"items"`
	Feeds     []string         `json:"feeds"`
	Target    string           `json:"target"`
	Reason    string           `json:"reason"`
	Kind      core.RequestKind `json:"kind"`
	ExpiresAt *time.Time       `json:"expires_at"`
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
	if len([]rune(b.Reason)) > 4000 {
		a.fail(w, r, badRequest("reason is longer than 4000 characters"))
		return
	}
	if b.Kind == "" {
		b.Kind = core.RequestNormal
	}
	if !b.Kind.Valid() || b.Kind == core.RequestRenewal {
		a.fail(w, r, badRequest("kind must be normal, seed or break_glass"))
		return
	}
	if b.Kind == core.RequestBreakGlass && strings.TrimSpace(b.Reason) == "" {
		a.fail(w, r, badRequest("break_glass requests need a reason"))
		return
	}
	if b.ExpiresAt != nil && !b.ExpiresAt.After(a.now()) {
		a.fail(w, r, badRequest("expires_at must be in the future"))
		return
	}
	feeds, err := a.cat.ListFeeds(r.Context())
	if err != nil {
		a.fail(w, r, err)
		return
	}
	for _, f := range append(slices.Clone(b.Feeds), b.Target) {
		if f != "" && !slices.ContainsFunc(feeds, func(x core.Feed) bool { return x.Name == f }) {
			a.fail(w, r, badRequest("unknown feed "+f))
			return
		}
	}
	target, err := core.ResolveTarget(feeds, b.Feeds, b.Target)
	if err != nil {
		a.fail(w, r, badRequest(strings.TrimPrefix(err.Error(), core.ErrInvalid.Error()+": ")))
		return
	}
	path, err := core.ChainTo(feeds, target)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	// Every step of the chain counts: an unprotected ref may only ask for targets outside the protected feeds.
	if err := a.requireProtectedRef(r, p, path); err != nil {
		a.fail(w, r, err)
		return
	}
	req := core.Request{Requester: core.Principal{Subject: p.Subject, Display: p.Display, Kind: p.Kind, Groups: slices.Clone(p.Groups)},
		Reason: b.Reason, Feeds: path, Target: target, Kind: b.Kind, ExpiresAt: utcPtr(b.ExpiresAt)}
	if ci := ciContext(r); ci != nil && ci.UserEmail != "" {
		req.OriginRequesters = []string{core.EmailOrigin(ci.UserEmail)}
	}
	seen := map[core.ID]bool{}
	var refused []refusedItem
	for i, it := range b.Items {
		if !it.Format.Valid() || it.Package == "" || it.Version == "" {
			a.fail(w, r, badRequest(fmt.Sprintf("items[%d]: format, package and version are required", i)))
			return
		}
		if it.Format == core.FormatOCI {
			it.Package = lockfile.UpstreamImage(it.Package, a.ownHosts(r), feedSet(feeds))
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
		if v.State == core.StateRevoked {
			msg, err := a.revokedMessage(r, v, it.Version)
			if err != nil {
				a.fail(w, r, err)
				return
			}
			refused = append(refused, refusedItem{Index: i, Format: it.Format, Package: it.Package, Version: it.Version, Message: msg})
			continue
		}
		req.Items = append(req.Items, core.RequestItem{VersionID: v.ID, Key: core.VersionKey{Ref: v.Ref, Version: v.Name}})
	}
	if len(refused) > 0 {
		a.fail(w, r, &revokedError{items: refused})
		return
	}
	created, err := a.cat.CreateRequest(r.Context(), req)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	if err := a.hooks.OnRequestCreated(r.Context(), created); err != nil {
		a.log.ErrorContext(r.Context(), "OnRequestCreated hook", "request", created.ID, "err", err)
	}
	if created.Kind == core.RequestBreakGlass {
		a.notifyBreakGlass(r, created)
	}
	a.respondRequest(w, r, http.StatusCreated, created, false)
}

// ownHosts are the names under which clients reach this registry: the public URL host and the
// request's Host, so an image already rewritten to Yardlock maps back to its upstream name.
func (a *API) ownHosts(r *http.Request) []string {
	hosts := []string{r.Host}
	if u, err := url.Parse(a.publicURL); err == nil && u.Host != "" {
		hosts = append(hosts, u.Host)
	}
	return hosts
}

func feedSet(feeds []core.Feed) func(string) bool {
	return func(name string) bool {
		return slices.ContainsFunc(feeds, func(f core.Feed) bool { return f.Name == name })
	}
}

func utcPtr(t *time.Time) *time.Time {
	if t == nil {
		return nil
	}
	u := t.UTC()
	return &u
}

func (a *API) notifyBreakGlass(r *http.Request, req core.Request) {
	if a.notifier == nil {
		return
	}
	n := core.Notification{Kind: core.NotifyBreakGlass, Subject: fmt.Sprintf("Break-glass request %d by %s", req.ID, req.Requester.Subject),
		Body: req.Reason, RequestID: req.ID}
	if len(req.Items) == 1 {
		n.VersionID = req.Items[0].VersionID
	}
	if err := a.notifier.Notify(r.Context(), n); err != nil {
		a.log.ErrorContext(r.Context(), "break-glass notification", "request", req.ID, "err", err)
	}
}

// resolve finds a version by name, for OCI also by tag, and otherwise asks Discover.
func (a *API) resolve(r *http.Request, k core.VersionKey) (core.Version, error) {
	v, err := a.resolveKnown(r, k)
	if err == nil || !isNotFound(err) || a.discover == nil {
		return v, err
	}
	return a.discover(r.Context(), k)
}

// resolveKnown finds a version the catalog already holds by name; for OCI a tag alias is accepted.
func (a *API) resolveKnown(r *http.Request, k core.VersionKey) (core.Version, error) {
	v, err := a.cat.GetVersion(r.Context(), k)
	if err == nil || !isNotFound(err) || k.Ref.Format != core.FormatOCI {
		return v, err
	}
	pkg, perr := a.cat.GetPackage(r.Context(), k.Ref)
	if perr != nil {
		return core.Version{}, perr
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
	var reqs []core.Request
	var next string
	if feed := q.Get("feed"); feed != "" {
		if a.queries == nil {
			a.fail(w, r, errNoQueries)
			return
		}
		if _, err := a.cat.GetFeed(r.Context(), feed); err != nil {
			a.fail(w, r, err)
			return
		}
		reqs, next, err = a.queries.ListRequestsByFeed(r.Context(), feed, f)
	} else {
		reqs, next, err = a.cat.ListRequests(r.Context(), f)
	}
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
	if p.Kind == core.PrincipalPipeline {
		a.fail(w, r, forbidden("pipelines cannot promote versions"))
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
	in := core.Decision{VersionID: id, Kind: core.DecisionPromotion, Decider: p, Feeds: []string{target.Name},
		SourceFeed: feeds[j].Name, Reason: b.Reason, DecidedAt: a.now().UTC(), CI: ciContext(r)}
	var d core.Decision
	if a.promoter == nil {
		d, err = a.cat.Promote(r.Context(), in)
	} else {
		var res approval.PromotionResult
		if res, err = a.promoter.Promote(r.Context(), in); err == nil && res.Pending != nil {
			a.respondRequest(w, r, http.StatusAccepted, *res.Pending, true)
			return
		}
		if err == nil {
			d = *res.Decision
		}
	}
	if err != nil {
		a.fail(w, r, err)
		return
	}
	a.fireDecision(r, core.DecisionEvent{Decision: d, Version: v})
	for _, rid := range d.Completed {
		a.requestCompleted(r, rid)
	}
	writeJSON(w, http.StatusOK, decisionView(d))
}

// requestCompleted loads a request a promotion decided and runs the completion hooks.
func (a *API) requestCompleted(r *http.Request, id core.ID) {
	req, err := a.cat.GetRequest(r.Context(), id)
	if err != nil {
		a.log.ErrorContext(r.Context(), "request after promotion", "request", id, "err", err)
		return
	}
	if err := a.hooks.OnRequestCompleted(r.Context(), req); err != nil {
		a.log.ErrorContext(r.Context(), "OnRequestCompleted hook", "request", id, "err", err)
	}
}

func (a *API) fireDecision(r *http.Request, e core.DecisionEvent) {
	if err := a.hooks.OnDecision(r.Context(), e); err != nil {
		a.log.ErrorContext(r.Context(), "OnDecision hook", "decision", e.Decision.ID, "err", err)
	}
}

type decideBody struct {
	Kind          string     `json:"kind"`
	ItemIDs       []int64    `json:"item_ids"`
	Feeds         []string   `json:"feeds"`
	ExpiresAt     *time.Time `json:"expires_at"`
	Reason        string     `json:"reason"`
	OverrideScans bool       `json:"override_scans"`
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
	if b.OverrideScans && kind != core.DecisionApprove {
		a.fail(w, r, badRequest("override_scans applies to approve"))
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
	if req.RequestedBy(p.Subject) {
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
	touched := decidedFeeds(req, b.ItemIDs, scope)
	all, err := a.cat.ListFeeds(r.Context())
	if err != nil {
		a.fail(w, r, err)
		return
	}
	var scoped []core.Feed
	for _, f := range all {
		if slices.Contains(touched, f.Name) {
			scoped = append(scoped, f)
		}
	}
	if err := requireApprover(p, scoped); err != nil {
		a.fail(w, r, err)
		return
	}
	if b.ExpiresAt != nil {
		bound := core.DefaultExpiry(now, scoped)
		if req.ExpiresAt != nil && (bound == nil || req.ExpiresAt.Before(*bound)) {
			bound = req.ExpiresAt
		}
		if bound != nil && b.ExpiresAt.After(*bound) {
			a.fail(w, r, badRequest("expires_at exceeds the feeds' default approval period or the request's expiry"))
			return
		}
	}
	ids := make([]core.ID, len(b.ItemIDs))
	for i, id := range b.ItemIDs {
		ids[i] = core.ID(id)
	}
	res, err := a.flow.Decide(r.Context(), core.DecideInput{RequestID: id, ItemIDs: ids, Kind: kind, Decider: p,
		Feeds: scope, ExpiresAt: b.ExpiresAt, Reason: b.Reason, At: now, OverrideScans: b.OverrideScans})
	if err != nil {
		a.fail(w, r, err)
		return
	}
	for _, d := range res.Items {
		cur := res.Request
		a.fireDecision(r, core.DecisionEvent{Decision: d.Decision, Version: d.Version, Request: &cur, Item: d.Item})
	}
	if res.Request.Status == core.RequestDecided {
		if err := a.hooks.OnRequestCompleted(r.Context(), res.Request); err != nil {
			a.log.ErrorContext(r.Context(), "OnRequestCompleted hook", "request", res.Request.ID, "err", err)
		}
	}
	a.respondRequest(w, r, http.StatusOK, res.Request, true)
}

// decidedFeeds are the feeds a decision approves into: its chain steps' feeds, or scope for an older request.
func decidedFeeds(req core.Request, itemIDs []int64, scope []string) []string {
	if req.Target == "" {
		return scope
	}
	var out []string
	for _, it := range req.Items {
		named := slices.Contains(itemIDs, int64(it.ID))
		pick := named || (len(itemIDs) == 0 && it.Status == core.ItemPending && slices.Contains(scope, it.Feed))
		if pick && it.Feed != "" && !slices.Contains(out, it.Feed) {
			out = append(out, it.Feed)
		}
	}
	return out
}
