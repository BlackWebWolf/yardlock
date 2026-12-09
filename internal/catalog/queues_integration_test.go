//go:build integration

package catalog_test

import (
	"slices"
	"testing"
	"time"

	"github.com/BlackWebWolf/yardlock/internal/catalog"
	"github.com/BlackWebWolf/yardlock/internal/core"
)

// pendingRequest files a request by who for fresh versions and optionally moves it into needs_review.
func (h *harness) pendingRequest(who core.Principal, review bool, feeds []string, versions ...string) core.Request {
	h.t.Helper()
	var items []core.RequestItem
	for _, name := range versions {
		v := h.version(name)
		items = append(items, core.RequestItem{VersionID: v.ID})
	}
	req := must(h.cat.CreateRequest(ctx, core.Request{Requester: who, Feeds: feeds, Items: items}))
	if review {
		ok(h.t, h.cat.SetRequestStatus(ctx, req.ID, core.RequestReview))
	}
	return req
}

func testOpenRequestsForVersion(t *testing.T, h *harness) {
	open := h.pendingRequest(requester, false, []string{"prod"}, "1.0.0")
	review := h.pendingRequest(reviewer, true, []string{"sandbox", "staging"}, "1.0.0", "2.0.0")
	cancelled := h.pendingRequest(requester, false, []string{"prod"}, "1.0.0")
	ok(t, h.cat.SetRequestStatus(ctx, cancelled.ID, core.RequestCancelled))
	h.pendingRequest(requester, false, []string{"prod"}, "2.0.0")

	got := must(h.cat.OpenRequestsForVersion(ctx, h.version("1.0.0").ID))
	if len(got) != 2 || got[0].ID != review.ID || got[1].ID != open.ID || !slices.Equal(got[0].Feeds, []string{"sandbox", "staging"}) ||
		got[0].Status != core.RequestReview {
		t.Fatalf("open requests = %+v", got)
	}
	if got := must(h.cat.OpenRequestsForVersion(ctx, h.version("3.0.0").ID)); len(got) != 0 {
		t.Fatalf("unrequested version = %+v", got)
	}
}

func itemIDs(es []catalog.QueueEntry) []core.ID {
	out := make([]core.ID, len(es))
	for i, e := range es {
		out[i] = e.Item.ID
	}
	return out
}

func testApprovalQueue(t *testing.T, h *harness) {
	a := h.pendingRequest(requester, true, []string{"prod"}, "1.0.0", "1.0.1")
	own := h.pendingRequest(reviewer, true, []string{"prod"}, "2.0.0")
	multi := h.pendingRequest(requester, true, []string{"sandbox", "staging"}, "3.0.0")
	h.pendingRequest(requester, false, []string{"prod"}, "4.0.0") // still scanning
	ok(t, h.cat.SetItemOutcome(ctx, a.Items[0].ID, core.Outcome{Kind: core.OutcomeNeedsReview, Reasons: []string{"new maintainer"}, RuleIDs: []string{"r1"}}))

	all := []string{"prod", "staging", "sandbox"}
	got, next, err := h.cat.ApprovalQueue(ctx, catalog.QueueQuery{Feeds: []string{"prod"}, ExcludeRequester: reviewer.Subject})
	ok(t, err)
	if next != "" || !slices.Equal(itemIDs(got), []core.ID{a.Items[0].ID, a.Items[1].ID}) {
		t.Fatalf("prod approver sees %v (next %q), want request %d only", itemIDs(got), next, a.ID)
	}
	e := got[0]
	if e.Request.ID != a.ID || e.Request.Requester.Subject != requester.Subject || e.Request.Kind != core.RequestNormal ||
		e.Item.Key.Ref.Name != "lodash" || e.Item.Key.Version != "1.0.0" || e.Item.Status != core.ItemPending ||
		e.Item.Outcome == nil || e.Item.Outcome.Kind != core.OutcomeNeedsReview || !slices.Equal(e.Item.Outcome.RuleIDs, []string{"r1"}) ||
		len(e.Request.Items) != 0 {
		t.Fatalf("entry = %+v", e)
	}
	if got[1].Item.Outcome != nil {
		t.Fatalf("unevaluated item has outcome %+v", got[1].Item.Outcome)
	}

	// The reviewer's own request is excluded; excluding nobody shows it.
	got, _, err = h.cat.ApprovalQueue(ctx, catalog.QueueQuery{Feeds: all, ExcludeRequester: reviewer.Subject})
	ok(t, err)
	if slices.ContainsFunc(got, func(e catalog.QueueEntry) bool { return e.Request.ID == own.ID }) || len(got) != 3 {
		t.Fatalf("own request leaked: %v", itemIDs(got))
	}
	got, _, err = h.cat.ApprovalQueue(ctx, catalog.QueueQuery{Feeds: all})
	ok(t, err)
	if len(got) != 4 {
		t.Fatalf("without exclusion: %v", itemIDs(got))
	}

	// A request spanning feeds needs approval rights on all of them.
	got, _, err = h.cat.ApprovalQueue(ctx, catalog.QueueQuery{Feeds: []string{"sandbox"}})
	ok(t, err)
	if len(got) != 0 {
		t.Fatalf("partial feed cover: %v", itemIDs(got))
	}
	got, _, err = h.cat.ApprovalQueue(ctx, catalog.QueueQuery{Feeds: []string{"sandbox", "staging"}})
	ok(t, err)
	if len(got) != 1 || got[0].Request.ID != multi.ID {
		t.Fatalf("multi-feed: %v", itemIDs(got))
	}
	if got, _, err = h.cat.ApprovalQueue(ctx, catalog.QueueQuery{}); err != nil || len(got) != 0 {
		t.Fatalf("no feeds: %v %v", got, err)
	}

	// Decided items drop out; paging walks the rest in item order.
	h.exec(`UPDATE request_items SET status = 'approved' WHERE id = $1`, a.Items[0].ID)
	var seen []core.ID
	cursor := ""
	for range 10 {
		page, nx, err := h.cat.ApprovalQueue(ctx, catalog.QueueQuery{Feeds: all, Page: core.Page{Limit: 1, Cursor: cursor}})
		ok(t, err)
		seen = append(seen, itemIDs(page)...)
		if cursor = nx; cursor == "" {
			break
		}
	}
	want := []core.ID{a.Items[1].ID, own.Items[0].ID, multi.Items[0].ID}
	if !slices.Equal(seen, want) {
		t.Fatalf("paged %v, want %v", seen, want)
	}
	if _, _, err := h.cat.ApprovalQueue(ctx, catalog.QueueQuery{Feeds: all, Page: core.Page{Cursor: "!!"}}); err == nil {
		t.Fatal("bad cursor accepted")
	}
}

func testPromotable(t *testing.T, h *harness) {
	a := h.approve("1.0.0", "sandbox")
	both := h.approve("2.0.0", "sandbox", "staging")
	c := h.approve("3.0.0", "sandbox")
	revoked := h.approve("4.0.0", "sandbox")
	expired := h.approve("5.0.0", "sandbox")
	prodOnly := h.approve("6.0.0", "staging")
	ok(t, h.cat.RevokeInFeed(ctx, h.feeds["sandbox"].ID, revoked.ID, t0))
	h.exec(`UPDATE versions SET expires_at = $2 WHERE id = $1`, expired.ID, t0.Add(-time.Hour))
	h.exec(`UPDATE feed_versions SET approved_at = $2 WHERE version_id = $1 AND feed_id = $3`, c.ID, t0.Add(-72*time.Hour), h.feeds["sandbox"].ID)

	got, err := h.cat.Promotable(ctx, catalog.PromotableQuery{Source: "sandbox", Target: "staging", Now: t0})
	ok(t, err)
	var ids []core.ID
	for _, e := range got {
		ids = append(ids, e.Version.ID)
	}
	// c has been in sandbox longest, so it leads; revoked, expired and already-promoted versions are absent.
	if !slices.Equal(ids, []core.ID{c.ID, a.ID}) {
		t.Fatalf("promotable = %v, want [%d %d] (not %d %d %d %d)", ids, c.ID, a.ID, both.ID, revoked.ID, expired.ID, prodOnly.ID)
	}
	if !got[0].InSourceSince.Equal(t0.Add(-72*time.Hour)) || got[0].Version.Ref.Name != "lodash" || got[0].Version.State != core.StateApproved {
		t.Fatalf("entry = %+v", got[0])
	}
	if got, err = h.cat.Promotable(ctx, catalog.PromotableQuery{Source: "sandbox", Target: "staging", Now: t0, Limit: 1}); err != nil || len(got) != 1 {
		t.Fatalf("limit: %v %v", got, err)
	}

	// Once promoted a version leaves the list; a revoked target row does not block a new promotion.
	_, err = h.promote(a, "sandbox", "staging")
	ok(t, err)
	got, err = h.cat.Promotable(ctx, catalog.PromotableQuery{Source: "sandbox", Target: "staging", Now: t0})
	ok(t, err)
	if len(got) != 1 || got[0].Version.ID != c.ID {
		t.Fatalf("after promotion: %+v", got)
	}
	ok(t, h.cat.RevokeInFeed(ctx, h.feeds["staging"].ID, a.ID, t0))
	if got, err = h.cat.Promotable(ctx, catalog.PromotableQuery{Source: "sandbox", Target: "staging", Now: t0}); err != nil || len(got) != 2 {
		t.Fatalf("after target revoke: %+v %v", got, err)
	}
}

func testListRequestsByFeed(t *testing.T, h *harness) {
	prod := h.pendingRequest(requester, false, []string{"prod"}, "1.0.0")
	stg := h.pendingRequest(requester, false, []string{"staging"}, "2.0.0")
	both := h.pendingRequest(reviewer, true, []string{"prod", "staging"}, "3.0.0")

	ids := func(rs []core.Request) []core.ID {
		out := make([]core.ID, len(rs))
		for i, r := range rs {
			out[i] = r.ID
		}
		return out
	}
	got, _, err := h.cat.ListRequestsByFeed(ctx, "staging", core.RequestFilter{})
	ok(t, err)
	if !slices.Equal(ids(got), []core.ID{both.ID, stg.ID}) {
		t.Fatalf("staging = %v", ids(got))
	}
	got, _, err = h.cat.ListRequestsByFeed(ctx, "prod", core.RequestFilter{Requester: requester.Subject})
	ok(t, err)
	if !slices.Equal(ids(got), []core.ID{prod.ID}) {
		t.Fatalf("prod by requester = %v", ids(got))
	}
	got, _, err = h.cat.ListRequestsByFeed(ctx, "prod", core.RequestFilter{Statuses: []core.RequestStatus{core.RequestReview}})
	ok(t, err)
	if !slices.Equal(ids(got), []core.ID{both.ID}) {
		t.Fatalf("prod needs_review = %v", ids(got))
	}
	// Paging keeps the filter: no short or empty pages while matches remain.
	first, next, err := h.cat.ListRequestsByFeed(ctx, "prod", core.RequestFilter{Page: core.Page{Limit: 1}})
	ok(t, err)
	if len(first) != 1 || next == "" {
		t.Fatalf("page 1 = %v next %q", ids(first), next)
	}
	second, next, err := h.cat.ListRequestsByFeed(ctx, "prod", core.RequestFilter{Page: core.Page{Limit: 1, Cursor: next}})
	ok(t, err)
	if len(second) != 1 || second[0].ID != prod.ID || next != "" {
		t.Fatalf("page 2 = %v next %q", ids(second), next)
	}
	all, _, err := h.cat.ListRequests(ctx, core.RequestFilter{})
	ok(t, err)
	if len(all) != 3 {
		t.Fatalf("unfiltered = %v", ids(all))
	}
}
