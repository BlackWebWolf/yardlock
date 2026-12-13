package api

import (
	"context"
	"fmt"
	"slices"
	"sync"
	"time"

	"github.com/BlackWebWolf/yardlock/internal/core"
)

var t0 = time.Date(2026, 12, 8, 10, 0, 0, 0, time.UTC)

// fakeCatalog implements only what the handlers call; any other method panics via the nil embedded interface.
type fakeCatalog struct {
	core.Catalog
	mu        sync.Mutex
	feeds     []core.Feed
	versions  map[core.ID]*core.Version
	requests  map[core.ID]*core.Request
	comments  []core.Comment
	decisions []core.Decision
	approvals map[[2]core.ID]bool
	nextID    core.ID
	stats     statsData
	aliases   map[core.ID][]string
	// scansMissing makes Decide refuse approvals without OverrideScans; promoteCompletes is what Promote settles.
	scansMissing     bool
	promoteCompletes []core.ID
}

func (f *fakeCatalog) GetPackage(_ context.Context, ref core.PackageRef) (core.Package, error) {
	for _, v := range f.versions {
		if v.Ref == ref {
			return core.Package{ID: v.PackageID, Ref: ref}, nil
		}
	}
	return core.Package{}, core.ErrNotFound
}

func (f *fakeCatalog) ResolveAlias(_ context.Context, pkg core.ID, alias string) (core.Version, error) {
	for _, v := range f.versions {
		if v.PackageID == pkg && slices.Contains(f.aliases[v.ID], alias) {
			return *v, nil
		}
	}
	return core.Version{}, core.ErrNotFound
}

func (f *fakeCatalog) OpenRequestsForVersion(_ context.Context, vid core.ID) ([]core.Request, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []core.Request
	for _, r := range f.requests {
		if r.Status == core.RequestDecided || r.Status == core.RequestCancelled {
			continue
		}
		if slices.ContainsFunc(r.Items, func(it core.RequestItem) bool { return it.VersionID == vid && it.Status == core.ItemPending }) {
			out = append(out, core.Request{ID: r.ID, Feeds: r.Feeds, Status: r.Status, CreatedAt: r.CreatedAt})
		}
	}
	slices.SortFunc(out, func(a, b core.Request) int { return int(b.ID - a.ID) })
	return out, nil
}

func (f *fakeCatalog) RejectedFeedsForVersion(_ context.Context, vid core.ID) ([]string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	last := map[string]core.RequestItem{}
	for _, r := range f.requests {
		for _, it := range r.Items {
			if it.VersionID != vid || it.Status == core.ItemPending {
				continue
			}
			for _, feed := range r.ItemFeeds(it) {
				if prev, ok := last[feed]; !ok || it.ID > prev.ID {
					last[feed] = it
				}
			}
		}
	}
	var out []string
	for feed, it := range last {
		if it.Status == core.ItemRejected {
			out = append(out, feed)
		}
	}
	slices.Sort(out)
	return out, nil
}

func newFakeCatalog() *fakeCatalog {
	one, two := core.ID(1), core.ID(2)
	return &fakeCatalog{
		feeds: []core.Feed{
			{ID: 1, Name: "sandbox", DefaultApprovalTTL: 30 * 24 * time.Hour, ApproverGroups: []string{"sandbox-approvers"}},
			{ID: 2, Name: "staging", PromotesFrom: &one, DefaultApprovalTTL: 365 * 24 * time.Hour, ApproverGroups: []string{"staging-approvers"}},
			{ID: 3, Name: "prod", PromotesFrom: &two, DefaultApprovalTTL: 365 * 24 * time.Hour, ApproverGroups: []string{"prod-approvers"}},
			{ID: 4, Name: "locked"},
		},
		versions: map[core.ID]*core.Version{}, requests: map[core.ID]*core.Request{}, approvals: map[[2]core.ID]bool{}, nextID: 100,
	}
}

func (f *fakeCatalog) addVersion(name string, state core.VersionState) core.ID {
	id := core.ID(len(f.versions) + 1)
	f.versions[id] = &core.Version{ID: id, Ref: core.PackageRef{Format: core.FormatNPM, Name: "pkg"}, Name: name, State: state,
		Digest: core.Digest("sha256:" + fmt.Sprintf("%064x", id)), Size: 10, DiscoveredAt: t0, StateChangedAt: t0}
	return id
}

func (f *fakeCatalog) ListFeeds(context.Context) ([]core.Feed, error) { return f.feeds, nil }

func (f *fakeCatalog) GetFeed(_ context.Context, name string) (core.Feed, error) {
	for _, x := range f.feeds {
		if x.Name == name {
			return x, nil
		}
	}
	return core.Feed{}, core.ErrNotFound
}

func (f *fakeCatalog) GetVersion(_ context.Context, k core.VersionKey) (core.Version, error) {
	for _, v := range f.versions {
		if v.Ref == k.Ref && v.Name == k.Version {
			return *v, nil
		}
	}
	return core.Version{}, core.ErrNotFound
}

func (f *fakeCatalog) GetVersionByID(_ context.Context, id core.ID) (core.Version, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if v, ok := f.versions[id]; ok {
		return *v, nil
	}
	return core.Version{}, core.ErrNotFound
}

func (f *fakeCatalog) CreateRequest(_ context.Context, r core.Request) (core.Request, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.nextID++
	r.ID, r.Status, r.CreatedAt, r.UpdatedAt = f.nextID, core.RequestOpen, t0, t0
	for i := range r.Items {
		f.nextID++
		r.Items[i].ID, r.Items[i].RequestID, r.Items[i].Status = f.nextID, r.ID, core.ItemPending
		if r.Target != "" {
			r.Items[i].Feed = f.firstPendingStep(r.Items[i].VersionID, r.Feeds)
		}
	}
	cp := r
	f.requests[r.ID] = &cp
	return r, nil
}

// firstPendingStep mirrors the catalog: the first chain feed the version is not active in, else the last.
func (f *fakeCatalog) firstPendingStep(vid core.ID, path []string) string {
	for _, name := range path {
		fd, _ := f.GetFeed(context.Background(), name)
		if !f.approvals[[2]core.ID{fd.ID, vid}] {
			return name
		}
	}
	return path[len(path)-1]
}

func (f *fakeCatalog) GetRequest(_ context.Context, id core.ID) (core.Request, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	r, ok := f.requests[id]
	if !ok {
		return core.Request{}, core.ErrNotFound
	}
	cp := *r
	cp.Items = slices.Clone(r.Items)
	return cp, nil
}

func (f *fakeCatalog) ListRequests(_ context.Context, flt core.RequestFilter) ([]core.Request, string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []core.Request
	for _, r := range f.requests {
		if flt.Requester != "" && r.Requester.Subject != flt.Requester {
			continue
		}
		if len(flt.Statuses) > 0 && !slices.Contains(flt.Statuses, r.Status) {
			continue
		}
		out = append(out, *r)
	}
	slices.SortFunc(out, func(a, b core.Request) int { return int(b.ID - a.ID) })
	next := ""
	if len(out) > flt.Page.Limit {
		out, next = out[:flt.Page.Limit], fmt.Sprint(out[flt.Page.Limit-1].ID)
	}
	return out, next, nil
}

func (f *fakeCatalog) SetRequestStatus(_ context.Context, id core.ID, s core.RequestStatus) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.requests[id].Status = s
	return nil
}

func (f *fakeCatalog) AddComment(_ context.Context, c core.Comment) (core.Comment, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.nextID++
	c.ID, c.CreatedAt = f.nextID, t0
	f.comments = append(f.comments, c)
	return c, nil
}

func (f *fakeCatalog) ListComments(_ context.Context, id core.ID) ([]core.Comment, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []core.Comment
	for _, c := range f.comments {
		if c.RequestID == id {
			out = append(out, c)
		}
	}
	return out, nil
}

func (f *fakeCatalog) RecordDecision(_ context.Context, d core.Decision) (core.Decision, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, r := range f.requests {
		for i, it := range r.Items {
			if it.ID != d.RequestItemID {
				continue
			}
			if r.RequestedBy(d.Decider.Subject) {
				return core.Decision{}, core.ErrSelfApproval
			}
			r.Items[i].Status = core.ItemRejected
			if d.Kind == core.DecisionApprove {
				r.Items[i].Status = core.ItemApproved
			}
		}
	}
	f.nextID++
	d.ID = f.nextID
	f.decisions = append(f.decisions, d)
	return d, nil
}

func (f *fakeCatalog) ListDecisions(_ context.Context, vid core.ID) ([]core.Decision, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []core.Decision
	for _, d := range f.decisions {
		if d.VersionID == vid {
			out = append(out, d)
		}
	}
	return out, nil
}

func (f *fakeCatalog) ListScans(context.Context, core.ID) ([]core.ScanVerdict, error) {
	return []core.ScanVerdict{{VersionID: 1, Scanner: "osv", Status: core.VerdictPass, StartedAt: t0, FinishedAt: t0,
		Findings: []core.Finding{{ID: "CVE-1", Severity: core.SeverityLow, Title: "t"}}}}, nil
}

func (f *fakeCatalog) Transition(_ context.Context, in core.TransitionInput) (core.Version, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	v := f.versions[in.VersionID]
	if v.State != in.From {
		return core.Version{}, core.ErrConflict
	}
	v.State = in.To
	return *v, nil
}

func (f *fakeCatalog) ApproveInFeed(_ context.Context, a core.FeedApproval) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.approvals[[2]core.ID{a.FeedID, a.VersionID}] = true
	return nil
}

func (f *fakeCatalog) Promote(_ context.Context, d core.Decision) (core.Decision, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	src, _ := f.GetFeed(context.Background(), d.SourceFeed)
	dst, _ := f.GetFeed(context.Background(), d.Feeds[0])
	if !f.approvals[[2]core.ID{src.ID, d.VersionID}] {
		return core.Decision{}, core.ErrNotApproved
	}
	f.approvals[[2]core.ID{dst.ID, d.VersionID}] = true
	f.nextID++
	d.ID = f.nextID
	d.Completed = f.promoteCompletes
	return d, nil
}

type recorder struct {
	mu        sync.Mutex
	decisions []core.DecisionEvent
	created   []core.Request
	completed []core.Request
}

func (h *recorder) OnRequestCompleted(_ context.Context, r core.Request) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.completed = append(h.completed, r)
	return nil
}

func (h *recorder) OnRequestCreated(_ context.Context, r core.Request) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.created = append(h.created, r)
	return nil
}

func (h *recorder) OnDecision(_ context.Context, e core.DecisionEvent) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.decisions = append(h.decisions, e)
	return nil
}

func (f *fakeCatalog) Revoke(ctx context.Context, in core.RevokeInput) (core.RevokeResult, error) {
	var names []string
	for _, fd := range f.feeds {
		if f.approvals[[2]core.ID{fd.ID, in.VersionID}] {
			names = append(names, fd.Name)
		}
	}
	d, err := f.RecordDecision(ctx, core.Decision{VersionID: in.VersionID, Kind: core.DecisionRevoke, Decider: in.Actor,
		Feeds: names, Reason: in.Reason, DecidedAt: in.At})
	if err != nil {
		return core.RevokeResult{}, err
	}
	v, err := f.Transition(ctx, core.TransitionInput{VersionID: in.VersionID, From: core.StateApproved, To: core.StateRevoked, Actor: in.Actor, Reason: in.Reason})
	return core.RevokeResult{Decision: d, Version: v}, err
}

func (f *fakeCatalog) Decide(ctx context.Context, in core.DecideInput) (core.DecideResult, error) {
	req, err := f.GetRequest(ctx, in.RequestID)
	if err != nil {
		return core.DecideResult{}, err
	}
	var items []core.RequestItem
	for _, it := range req.Items {
		inScope := it.Feed == "" || len(in.Feeds) == 0 || slices.Contains(in.Feeds, it.Feed)
		if len(in.ItemIDs) == 0 && it.Status == core.ItemPending && inScope || slices.Contains(in.ItemIDs, it.ID) {
			if !inScope {
				return core.DecideResult{}, core.ErrInvalid
			}
			items = append(items, it)
		}
	}
	if len(in.ItemIDs) > 0 && len(items) != len(in.ItemIDs) {
		return core.DecideResult{}, core.ErrInvalid
	}
	if len(items) == 0 {
		return core.DecideResult{}, core.ErrConflict
	}
	if in.Kind == core.DecisionApprove && f.scansMissing && !in.OverrideScans {
		return core.DecideResult{}, fmt.Errorf("%w: item %d", core.ErrScansMissing, items[0].ID)
	}
	var res core.DecideResult
	for _, it := range items {
		v, err := f.GetVersionByID(ctx, it.VersionID)
		if err != nil {
			return res, err
		}
		if it.Status != core.ItemPending || (v.State != core.StateNeedsReview && (v.State != core.StateApproved || in.Kind != core.DecisionApprove)) {
			return res, core.ErrConflict
		}
	}
	for _, it := range items {
		v, _ := f.GetVersionByID(ctx, it.VersionID)
		d := core.Decision{RequestItemID: it.ID, VersionID: v.ID, Kind: in.Kind, Decider: in.Decider, Reason: in.Reason, DecidedAt: in.At}
		if in.Kind == core.DecisionApprove {
			d.Feeds, d.ExpiresAt = req.ItemFeeds(it), in.ExpiresAt
			if it.Feed == "" && len(in.Feeds) > 0 {
				d.Feeds = in.Feeds
			}
		}
		if d, err = f.RecordDecision(ctx, d); err != nil {
			return res, err
		}
		to := core.StateRejected
		if in.Kind == core.DecisionApprove {
			to = core.StateApproved
		}
		if v.State != to {
			if _, err := f.Transition(ctx, core.TransitionInput{VersionID: v.ID, From: v.State, To: to}); err != nil {
				return res, err
			}
		}
		for _, name := range d.Feeds {
			fd, _ := f.GetFeed(ctx, name)
			if err := f.ApproveInFeed(ctx, core.FeedApproval{FeedID: fd.ID, VersionID: v.ID, DecisionID: d.ID}); err != nil {
				return res, err
			}
		}
		v, _ = f.GetVersionByID(ctx, v.ID)
		res.Items = append(res.Items, core.ItemDecision{Decision: d, Item: it, Version: v})
		if in.Kind == core.DecisionApprove && it.Feed != "" && it.Feed != req.Target {
			f.advance(in.RequestID, it)
		}
	}
	req, _ = f.GetRequest(ctx, in.RequestID)
	if !slices.ContainsFunc(req.Items, func(it core.RequestItem) bool { return it.Status == core.ItemPending }) {
		_ = f.SetRequestStatus(ctx, in.RequestID, core.RequestDecided)
	}
	res.Request, _ = f.GetRequest(ctx, in.RequestID)
	return res, nil
}

// advance files the next chain step after it was approved, as the catalog does.
func (f *fakeCatalog) advance(rid core.ID, it core.RequestItem) {
	f.mu.Lock()
	defer f.mu.Unlock()
	r := f.requests[rid]
	i := slices.Index(r.Feeds, it.Feed)
	for _, next := range r.Feeds[i+1:] {
		fd, _ := f.GetFeed(context.Background(), next)
		if f.approvals[[2]core.ID{fd.ID, it.VersionID}] {
			continue
		}
		f.nextID++
		r.Items = append(r.Items, core.RequestItem{ID: f.nextID, RequestID: rid, VersionID: it.VersionID, Key: it.Key, Feed: next,
			Status: core.ItemPending})
		return
	}
}
