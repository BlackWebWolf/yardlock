package cli

import (
	"context"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/BlackWebWolf/yardlock/internal/core"
)

var t0 = time.Date(2026, 12, 8, 10, 0, 0, 0, time.UTC)

// fakeCatalog implements only what the handlers under test call; any other method panics via the nil embedded interface.
type fakeCatalog struct {
	core.Catalog
	mu        sync.Mutex
	feeds     []core.Feed
	versions  []*core.Version
	approvals map[core.ID][]core.FeedApproval
	requests  map[core.ID]*core.Request
	decisions []core.Decision
	nextID    core.ID
	reports   reportData
	findings  []core.Finding
	aliases   []core.VersionAlias
	// scansMissing makes Decide refuse approvals without OverrideScans.
	scansMissing bool
}

func newFakeCatalog() *fakeCatalog {
	one, two := core.ID(1), core.ID(2)
	return &fakeCatalog{
		feeds: []core.Feed{
			{ID: 1, Name: "sandbox", ApproverGroups: []string{"sandbox-approvers"}},
			{ID: 2, Name: "staging", PromotesFrom: &one, DefaultApprovalTTL: 365 * 24 * time.Hour, ApproverGroups: []string{"staging-approvers"}},
			{ID: 3, Name: "prod", PromotesFrom: &two, DefaultApprovalTTL: 365 * 24 * time.Hour, ApproverGroups: []string{"prod-approvers"}},
		},
		approvals: map[core.ID][]core.FeedApproval{}, requests: map[core.ID]*core.Request{}, nextID: 100,
	}
}

func (f *fakeCatalog) add(format core.Format, name, ver string, state core.VersionState) core.ID {
	f.mu.Lock()
	defer f.mu.Unlock()
	pid := core.ID(1)
	for _, v := range f.versions {
		if v.Ref == (core.PackageRef{Format: format, Name: name}) {
			pid = v.PackageID
			break
		}
		pid = max(pid, v.PackageID+1)
	}
	id := core.ID(len(f.versions) + 1)
	f.versions = append(f.versions, &core.Version{ID: id, PackageID: pid, Ref: core.PackageRef{Format: format, Name: name}, Name: ver,
		State: state, Digest: core.Digest("sha256:" + string(rune('a'+id%6)) + "00"), DiscoveredAt: t0, StateChangedAt: t0})
	return id
}

func (f *fakeCatalog) version(id core.ID) *core.Version {
	for _, v := range f.versions {
		if v.ID == id {
			return v
		}
	}
	return nil
}

func (f *fakeCatalog) feed(name string) core.Feed {
	for _, x := range f.feeds {
		if x.Name == name {
			return x
		}
	}
	return core.Feed{}
}

func (f *fakeCatalog) ListFeeds(context.Context) ([]core.Feed, error) { return f.feeds, nil }

func (f *fakeCatalog) GetVersion(_ context.Context, k core.VersionKey) (core.Version, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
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
	if v := f.version(id); v != nil {
		return *v, nil
	}
	return core.Version{}, core.ErrNotFound
}

func (f *fakeCatalog) GetPackage(_ context.Context, ref core.PackageRef) (core.Package, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, v := range f.versions {
		if v.Ref == ref {
			return core.Package{ID: v.PackageID, Ref: ref, Upstream: "https://registry.example", CreatedAt: t0}, nil
		}
	}
	return core.Package{}, core.ErrNotFound
}

func (f *fakeCatalog) ResolveAlias(context.Context, core.ID, string) (core.Version, error) {
	return core.Version{}, core.ErrNotFound
}

func (f *fakeCatalog) SearchPackages(_ context.Context, flt core.PackageFilter) ([]core.Package, string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	seen := map[core.ID]bool{}
	var out []core.Package
	for _, v := range f.versions {
		if flt.Format != "" && v.Ref.Format != flt.Format || !strings.Contains(v.Ref.Name, flt.Query) {
			continue
		}
		if !seen[v.PackageID] {
			seen[v.PackageID] = true
			out = append(out, core.Package{ID: v.PackageID, Ref: v.Ref, Upstream: "https://registry.example", CreatedAt: t0})
		}
	}
	return out, "", nil
}

func (f *fakeCatalog) ListVersions(_ context.Context, flt core.VersionFilter) ([]core.Version, string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []core.Version
	for _, v := range f.versions {
		if v.PackageID != flt.PackageID || (len(flt.States) > 0 && !slices.Contains(flt.States, v.State)) {
			continue
		}
		if flt.Feed != "" && !slices.ContainsFunc(f.approvals[v.ID], func(a core.FeedApproval) bool { return a.FeedName == flt.Feed && a.Active() }) {
			continue
		}
		out = append(out, *v)
	}
	return out, "", nil
}

func (f *fakeCatalog) FeedApprovals(_ context.Context, id core.ID) ([]core.FeedApproval, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.approvals[id]), nil
}

func (f *fakeCatalog) ListAliases(_ context.Context, pid core.ID) ([]core.VersionAlias, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []core.VersionAlias
	for _, a := range f.aliases {
		if a.PackageID == pid {
			out = append(out, a)
		}
	}
	return out, nil
}

func (f *fakeCatalog) CreateRequest(_ context.Context, r core.Request) (core.Request, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.nextID++
	r.ID, r.Status, r.CreatedAt, r.UpdatedAt = f.nextID, core.RequestOpen, t0, t0
	for i := range r.Items {
		f.nextID++
		r.Items[i].ID, r.Items[i].RequestID, r.Items[i].Status = f.nextID, r.ID, core.ItemPending
	}
	cp := r
	f.requests[r.ID] = &cp
	return r, nil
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

func (f *fakeCatalog) ListComments(context.Context, core.ID) ([]core.Comment, error) { return nil, nil }

func (f *fakeCatalog) ListScans(_ context.Context, id core.ID) ([]core.ScanVerdict, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return []core.ScanVerdict{{VersionID: id, Scanner: "osv", Status: core.VerdictPass, Summary: "no known vulnerabilities",
		Findings: slices.Clone(f.findings), StartedAt: t0, FinishedAt: t0}}, nil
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

func (f *fakeCatalog) Decide(_ context.Context, in core.DecideInput) (core.DecideResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	req, ok := f.requests[in.RequestID]
	if !ok {
		return core.DecideResult{}, core.ErrNotFound
	}
	if in.Kind == core.DecisionApprove && f.scansMissing && !in.OverrideScans {
		return core.DecideResult{}, core.ErrScansMissing
	}
	var res core.DecideResult
	for i, it := range req.Items {
		if it.Status != core.ItemPending || (len(in.ItemIDs) > 0 && !slices.Contains(in.ItemIDs, it.ID)) {
			continue
		}
		v := f.version(it.VersionID)
		d := core.Decision{RequestItemID: it.ID, VersionID: v.ID, Kind: in.Kind, Decider: in.Decider, Reason: in.Reason, DecidedAt: in.At}
		v.State, req.Items[i].Status = core.StateRejected, core.ItemRejected
		if in.Kind == core.DecisionApprove {
			v.State, req.Items[i].Status = core.StateApproved, core.ItemApproved
			d.Feeds, d.ExpiresAt = in.Feeds, in.ExpiresAt
			exp := t0.Add(365 * 24 * time.Hour)
			if in.ExpiresAt != nil {
				exp = *in.ExpiresAt
			}
			v.ExpiresAt = &exp
			for _, name := range in.Feeds {
				f.approvals[v.ID] = append(f.approvals[v.ID], core.FeedApproval{FeedID: f.feed(name).ID, FeedName: name, VersionID: v.ID, ApprovedAt: t0})
			}
		}
		f.nextID++
		d.ID = f.nextID
		f.decisions = append(f.decisions, d)
		res.Items = append(res.Items, core.ItemDecision{Decision: d, Item: req.Items[i], Version: *v})
	}
	if len(res.Items) == 0 {
		return res, core.ErrConflict
	}
	req.Status = core.RequestDecided
	if slices.ContainsFunc(req.Items, func(it core.RequestItem) bool { return it.Status == core.ItemPending }) {
		req.Status = core.RequestReview
	}
	res.Request = *req
	res.Request.Items = slices.Clone(req.Items)
	return res, nil
}

func (f *fakeCatalog) Revoke(_ context.Context, in core.RevokeInput) (core.RevokeResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	v := f.version(in.VersionID)
	if v == nil || v.State != core.StateApproved {
		return core.RevokeResult{}, core.ErrInvalidTransition
	}
	v.State = core.StateRevoked
	for i := range f.approvals[v.ID] {
		f.approvals[v.ID][i].RevokedAt = &in.At
	}
	f.nextID++
	return core.RevokeResult{Decision: core.Decision{ID: f.nextID, VersionID: v.ID, Kind: core.DecisionRevoke, Decider: in.Actor, Reason: in.Reason}, Version: *v}, nil
}

func (f *fakeCatalog) Promote(_ context.Context, d core.Decision) (core.Decision, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !slices.ContainsFunc(f.approvals[d.VersionID], func(a core.FeedApproval) bool { return a.FeedName == d.SourceFeed && a.Active() }) {
		return core.Decision{}, core.ErrNotApproved
	}
	dst, src := f.feed(d.Feeds[0]), f.feed(d.SourceFeed)
	f.approvals[d.VersionID] = append(f.approvals[d.VersionID], core.FeedApproval{FeedID: dst.ID, FeedName: dst.Name, VersionID: d.VersionID, ApprovedAt: t0, PromotedFrom: &src.ID})
	f.nextID++
	d.ID = f.nextID
	return d, nil
}

func (f *fakeCatalog) GetFeed(_ context.Context, name string) (core.Feed, error) {
	if fd := f.feed(name); fd.ID != 0 {
		return fd, nil
	}
	return core.Feed{}, core.ErrNotFound
}

func (f *fakeCatalog) LastPulled(context.Context, []core.ID) (map[core.ID]core.PullSummary, error) {
	return map[core.ID]core.PullSummary{}, nil
}

func (f *fakeCatalog) OpenRequestsForVersion(_ context.Context, vid core.ID) ([]core.Request, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []core.Request
	for _, r := range f.requests {
		if r.Status == core.RequestOpen && slices.ContainsFunc(r.Items, func(it core.RequestItem) bool {
			return it.VersionID == vid && it.Status == core.ItemPending
		}) {
			out = append(out, *r)
		}
	}
	return out, nil
}
