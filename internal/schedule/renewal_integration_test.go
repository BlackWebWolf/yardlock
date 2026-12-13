//go:build integration

package schedule_test

import (
	"slices"
	"testing"
	"time"

	"github.com/BlackWebWolf/yardlock/internal/catalog"
	"github.com/BlackWebWolf/yardlock/internal/core"
	"github.com/BlackWebWolf/yardlock/internal/schedule"
)

const day = 24 * time.Hour

func (e *env) expiresIn(v core.Version, d time.Duration) {
	e.t.Helper()
	e.exec(`UPDATE versions SET expires_at = $2 WHERE id = $1`, v.ID, e.now.Add(d))
}

func (e *env) renewals(feed string) []core.Request {
	e.t.Helper()
	rows, err := e.pool.Query(ctx, `SELECT id FROM requests WHERE kind = 'renewal' AND feeds = ARRAY[$1]::text[] ORDER BY id`, feed)
	e.check(err)
	var out []core.Request
	for rows.Next() {
		var id core.ID
		e.check(rows.Scan(&id))
		r, err := e.cat.GetRequest(ctx, id)
		e.check(err)
		out = append(out, r)
	}
	e.check(rows.Err())
	return out
}

func itemFor(r core.Request, v core.Version) core.RequestItem {
	for _, it := range r.Items {
		if it.VersionID == v.ID {
			return it
		}
	}
	return core.RequestItem{}
}

func versionIDs(r core.Request) []core.ID {
	var out []core.ID
	for _, it := range r.Items {
		out = append(out, it.VersionID)
	}
	slices.Sort(out)
	return out
}

func (e *env) expiry(v core.Version) time.Time {
	e.t.Helper()
	got, err := e.cat.GetVersionByID(ctx, v.ID)
	e.check(err)
	if got.ExpiresAt == nil {
		e.t.Fatalf("version %d has no expiry", v.ID)
	}
	return *got.ExpiresAt
}

func TestRenewal(t *testing.T) {
	e := setup(t)
	e.s.Renewals, e.s.RenewalWindow = e.cat, schedule.DefaultRenewalWindow
	carol := core.Principal{Subject: "oidc:carol", Kind: core.PrincipalUser}

	soon1, soon2, late := e.approved("prod"), e.approved("prod"), e.approved("prod")
	e.expiresIn(soon1, 10*day)
	e.expiresIn(soon2, 29*day)
	e.expiresIn(late, 60*day)
	stg := e.approved("staging")
	e.expiresIn(stg, 5*day)
	untimed := e.approved("prod")
	e.exec(`UPDATE versions SET expires_at = NULL WHERE id = $1`, untimed.ID)

	e.check(e.s.Renew(ctx))
	prod := e.renewals("prod")
	if len(prod) != 1 || len(e.renewals("staging")) != 1 || len(e.renewals("sandbox")) != 0 {
		t.Fatalf("renewal requests: prod %d staging %d", len(prod), len(e.renewals("staging")))
	}
	r := prod[0]
	if r.Kind != core.RequestRenewal || r.Status != core.RequestReview || r.Requester.Subject != core.RenewalPrincipal.Subject ||
		!slices.Equal(versionIDs(r), []core.ID{soon1.ID, soon2.ID}) {
		t.Fatalf("prod renewal %+v items %v", r, versionIDs(r))
	}
	if it := r.Items[0]; it.Outcome == nil || it.Outcome.Kind != core.OutcomeNeedsReview {
		t.Fatalf("item outcome %+v", it.Outcome)
	}
	queue, _, err := e.cat.ApprovalQueue(ctx, catalog.QueueQuery{Feeds: []string{"prod"}, ExcludeRequester: carol.Subject})
	e.check(err)
	if len(queue) != 2 || queue[0].Request.Kind != core.RequestRenewal {
		t.Fatalf("approval queue %+v", queue)
	}

	t.Run("re-running does not duplicate", func(t *testing.T) {
		e.check(e.s.Renew(ctx))
		again := e.renewals("prod")
		if len(again) != 1 || again[0].ID != r.ID || len(again[0].Items) != 2 {
			t.Fatalf("after re-run: %d requests, %+v", len(again), again)
		}
	})

	soon3 := e.approved("prod")
	e.expiresIn(soon3, 20*day)
	t.Run("new expiring versions join the open request", func(t *testing.T) {
		e.check(e.s.Renew(ctx))
		got := e.renewals("prod")
		if len(got) != 1 || !slices.Equal(versionIDs(got[0]), []core.ID{soon1.ID, soon2.ID, soon3.ID}) {
			t.Fatalf("items %v", versionIDs(got[0]))
		}
		r = got[0]
	})

	t.Run("approving extends the expiry without a fetch", func(t *testing.T) {
		fetches := e.jobs("fetch")
		res, err := e.cat.Decide(ctx, core.DecideInput{RequestID: r.ID, ItemIDs: []core.ID{itemFor(r, soon1).ID},
			Kind: core.DecisionApprove, Decider: carol, Feeds: []string{"prod"}, Reason: "still used"})
		e.check(err)
		if want := e.now.Add(365 * day); !e.expiry(soon1).Equal(want) || e.state(soon1) != core.StateApproved || !e.served(soon1, "prod") {
			t.Fatalf("soon1 expiry %v state %s, want %v", e.expiry(soon1), e.state(soon1), want)
		}
		if e.jobs("fetch") != fetches || res.Items[0].Decision.ExpiresAt == nil {
			t.Fatalf("fetch jobs %d -> %d, decision %+v", fetches, e.jobs("fetch"), res.Items[0].Decision)
		}
		if got, _ := e.cat.GetVersionByID(ctx, soon2.ID); !got.ExpiresAt.Equal(e.now.Add(29 * day)) {
			t.Fatalf("soon2 changed: %v", got.ExpiresAt)
		}
	})

	t.Run("declined and renewed versions are not filed again", func(t *testing.T) {
		_, err := e.cat.Decide(ctx, core.DecideInput{RequestID: r.ID, ItemIDs: []core.ID{itemFor(r, soon2).ID},
			Kind: core.DecisionReject, Decider: carol, Feeds: []string{"prod"}, Reason: "let it lapse"})
		e.check(err)
		e.now = e.now.Add(day)
		e.check(e.s.Renew(ctx))
		if got := e.renewals("prod"); len(got) != 1 || len(got[0].Items) != 3 {
			t.Fatalf("after decisions: %d requests", len(got))
		}
	})

	t.Run("expired items lapse and close the request", func(t *testing.T) {
		e.expiresIn(soon3, -time.Minute)
		_, err := e.s.Expire(ctx)
		e.check(err)
		e.check(e.s.Renew(ctx))
		got := e.renewals("prod")
		if len(got) != 1 || got[0].Status != core.RequestDecided || itemFor(got[0], soon3).Status != core.ItemRejected {
			t.Fatalf("request %+v", got)
		}
		next := e.approved("prod")
		e.expiresIn(next, 3*day)
		e.check(e.s.Renew(ctx))
		got = e.renewals("prod")
		if len(got) != 2 || !slices.Equal(versionIDs(got[1]), []core.ID{next.ID}) {
			t.Fatalf("after close: %d requests", len(got))
		}
	})

	t.Run("renewal lifts a seed plan cap for promotion", func(t *testing.T) {
		v := e.discover(e.now.Add(-30 * day))
		e.step(v, core.StateDiscovered, core.StateRequested)
		capAt := e.now.Add(15 * day)
		req, err := e.cat.CreateRequest(ctx, core.Request{Requester: core.Principal{Subject: "oidc:sam"}, Feeds: []string{"staging"},
			Kind: core.RequestSeed, ExpiresAt: &capAt, Items: []core.RequestItem{{VersionID: v.ID}}})
		e.check(err)
		e.step(v, core.StateRequested, core.StateQuarantined)
		d, err := e.cat.RecordDecision(ctx, core.Decision{RequestItemID: req.Items[0].ID, VersionID: v.ID, Kind: core.DecisionApprove,
			Decider: carol, Feeds: []string{"staging"}})
		e.check(err)
		e.step(v, core.StateQuarantined, core.StateApproved)
		e.check(e.cat.ApproveInFeed(ctx, core.FeedApproval{FeedID: e.feeds["staging"].ID, VersionID: v.ID, DecisionID: d.ID}))
		if !e.expiry(v).Equal(capAt) {
			t.Fatalf("seed cap not applied: %v", e.expiry(v))
		}
		e.check(e.s.Renew(ctx))
		stgReq := e.renewals("staging")
		last := stgReq[len(stgReq)-1]
		it := itemFor(last, v)
		if it.ID == 0 {
			t.Fatalf("capped seed version not filed: %v", versionIDs(last))
		}
		_, err = e.cat.Decide(ctx, core.DecideInput{RequestID: last.ID, ItemIDs: []core.ID{it.ID}, Kind: core.DecisionApprove,
			Decider: carol, Feeds: []string{"staging"}, Reason: "renew"})
		e.check(err)
		if c, err := e.cat.RequestExpiryCap(ctx, v.ID); err != nil || c != nil {
			t.Fatalf("cap after renewal %v %v", c, err)
		}
	})
}
