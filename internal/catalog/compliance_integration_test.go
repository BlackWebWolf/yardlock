//go:build integration

package catalog_test

import (
	"slices"
	"testing"
	"time"

	"github.com/BlackWebWolf/yardlock/internal/catalog"
	"github.com/BlackWebWolf/yardlock/internal/core"
)

func testFeedInventory(t *testing.T, h *harness) {
	h.exec(`INSERT INTO user_identities (provider, subject, display, first_seen_at, last_seen_at)
		VALUES ('default', 'oidc:reviewer', 'Rita Reviewer', now(), now())`)
	a := h.approve("1.0.0", "staging", "prod")
	b := h.approve("2.0.0", "staging")
	gone := h.approve("3.0.0", "prod")
	must(h.cat.Revoke(ctx, core.RevokeInput{VersionID: gone.ID, Actor: reviewer, Reason: "compromised"}))
	h.exec(`UPDATE request_items SET outcome_reasons = '{needs-review}' WHERE version_id = $1`, a.ID)
	ok(t, h.cat.LogPull(ctx, core.PullRecord{At: t0.Add(time.Hour), Feed: "prod", VersionID: a.ID, Served: true}))
	ok(t, h.cat.LogPull(ctx, core.PullRecord{At: t0.Add(2 * time.Hour), Feed: "staging", VersionID: a.ID, Served: true}))
	ok(t, h.cat.LogPull(ctx, core.PullRecord{At: t0.Add(3 * time.Hour), Feed: "prod", VersionID: a.ID, Served: false}))

	inv := must(h.cat.FeedInventory(ctx, "prod", h.now))
	if len(inv) != 1 || inv[0].Version.ID != a.ID {
		t.Fatalf("prod inventory = %+v", inv)
	}
	e := inv[0]
	if e.Decision.Kind != core.DecisionApprove || e.Decision.Decider.Display != "Rita Reviewer" || e.RequestID == 0 ||
		e.Requester != requester.Subject || !slices.Equal(e.Rules, []string{"needs-review"}) || e.PromotedFrom != "" {
		t.Fatalf("prod entry = %+v", e)
	}
	if e.LastPulled == nil || !e.LastPulled.Equal(t0.Add(time.Hour)) {
		t.Fatalf("last pulled from prod = %v, want the served prod pull only", e.LastPulled)
	}
	if got := must(h.cat.FeedInventory(ctx, "staging", h.now)); len(got) != 2 || got[0].Version.ID != a.ID || got[1].Version.ID != b.ID {
		t.Fatalf("staging inventory = %+v", got)
	}

	// An approval that has lapsed leaves the inventory.
	h.exec(`UPDATE versions SET expires_at = $2 WHERE id = $1`, a.ID, t0.Add(24*time.Hour))
	if got := must(h.cat.FeedInventory(ctx, "prod", t0.Add(48*time.Hour))); len(got) != 0 {
		t.Fatalf("expired version still listed: %+v", got)
	}
	h.exec(`UPDATE versions SET expires_at = NULL WHERE id = $1`, a.ID)

	// A promoted version shows the promotion and keeps the request of its approval.
	c := h.approve("4.0.0", "staging")
	must(h.promote(c, "staging", "prod"))
	for _, e := range must(h.cat.FeedInventory(ctx, "prod", h.now)) {
		if e.Version.ID == c.ID && (e.PromotedFrom != "staging" || e.Decision.Kind != core.DecisionPromotion || e.RequestID == 0) {
			t.Fatalf("promoted entry = %+v", e)
		}
	}
	if _, err := h.cat.FeedInventory(ctx, "nope", h.now); err == nil {
		t.Fatal("unknown feed accepted")
	}
}

func testPackageUsage(t *testing.T, h *harness) {
	a, b := h.version("1.0.0"), h.version("2.0.0")
	pull := func(at time.Duration, feed string, v core.Version, client, display string, served bool) {
		ok(t, h.cat.LogPull(ctx, core.PullRecord{At: t0.Add(at), Feed: feed, VersionID: v.ID, Client: client,
			ClientDisplay: display, Served: served}))
	}
	pull(0, "prod", a, "gitlab:project/1", "acme/api", true)
	pull(time.Hour, "prod", a, "gitlab:project/1", "acme/api", true)
	pull(2*time.Hour, "prod", a, "gitlab:project/2", "acme/web", true)
	pull(3*time.Hour, "staging", a, "token:7", "", true)
	pull(4*time.Hour, "prod", b, "gitlab:project/1", "acme/api", true)
	pull(5*time.Hour, "prod", a, "", "", true)
	pull(6*time.Hour, "prod", a, "", "", true)
	pull(7*time.Hour, "prod", b, "gitlab:project/3", "acme/cli", false) // refused: not usage

	rows := must(h.cat.PackageUsage(ctx, catalog.UsageQuery{PackageID: a.PackageID, Since: t0.Add(-time.Hour)}))
	type key struct{ v, feed, client string }
	got := map[key]catalog.UsageRow{}
	for _, r := range rows {
		got[key{r.Version, r.Feed, r.Client}] = r
	}
	if len(rows) != 5 {
		t.Fatalf("usage rows = %+v", rows)
	}
	if r := got[key{"1.0.0", "prod", "gitlab:project/1"}]; r.Pulls != 2 || r.ClientDisplay != "acme/api" ||
		!r.FirstAt.Equal(t0) || !r.LastAt.Equal(t0.Add(time.Hour)) {
		t.Fatalf("project 1 on 1.0.0 = %+v", r)
	}
	if r := got[key{"1.0.0", "prod", ""}]; r.Pulls != 2 {
		t.Fatalf("anonymous pulls = %+v", r)
	}
	if rows[0].Version != "1.0.0" || rows[0].Client != "" {
		t.Fatalf("rows are not newest first: %+v", rows[0])
	}
	if _, refused := got[key{"2.0.0", "prod", "gitlab:project/3"}]; refused {
		t.Fatal("refused pull counted as usage")
	}

	only := must(h.cat.PackageUsage(ctx, catalog.UsageQuery{PackageID: a.PackageID, Versions: []core.ID{b.ID}, Feed: "prod"}))
	if len(only) != 1 || only[0].Version != "2.0.0" {
		t.Fatalf("version filter = %+v", only)
	}
	if late := must(h.cat.PackageUsage(ctx, catalog.UsageQuery{PackageID: a.PackageID, Since: t0.Add(5 * time.Hour)})); len(late) != 1 {
		t.Fatalf("since filter = %+v", late)
	}
}

func testFeedChanges(t *testing.T, h *harness) {
	a := h.approve("1.0.0", "prod")
	h.now = t0.Add(time.Hour)
	b := h.approve("2.0.0", "staging")
	must(h.promote(b, "staging", "prod"))
	h.now = t0.Add(2 * time.Hour)
	must(h.cat.Revoke(ctx, core.RevokeInput{VersionID: a.ID, Actor: reviewer, Reason: "compromised"}))

	// A rejected request for prod.
	r := h.version("3.0.0")
	r = h.step(r, core.StateDiscovered, core.StateRequested)
	req := must(h.cat.CreateRequest(ctx, core.Request{Requester: requester, Feeds: []string{"prod"}, Items: []core.RequestItem{{VersionID: r.ID}}}))
	h.setState(r, core.StateNeedsReview)
	h.now = t0.Add(3 * time.Hour)
	must(h.cat.Decide(ctx, core.DecideInput{RequestID: req.ID, Kind: core.DecisionReject, Decider: reviewer, Reason: "unmaintained"}))

	// An approval in prod that lapses at t0+5h.
	x := h.approve("4.0.0", "prod")
	h.exec(`UPDATE versions SET expires_at = $2 WHERE id = $1`, x.ID, t0.Add(5*time.Hour))
	h.now = t0.Add(6 * time.Hour)

	got := must(h.cat.FeedChanges(ctx, "prod", t0.Add(-time.Minute), h.now))
	var kinds []string
	for _, c := range got {
		kinds = append(kinds, string(c.Kind)+" "+c.Version.Name)
	}
	want := []string{"approved 1.0.0", "promoted 2.0.0", "revoked 1.0.0", "rejected 3.0.0", "approved 4.0.0", "expired 4.0.0"}
	if !slices.Equal(kinds, want) {
		t.Fatalf("changes = %v, want %v", kinds, want)
	}
	for _, c := range got {
		switch c.Kind {
		case catalog.ChangePromoted:
			if c.SourceFeed != "staging" || c.RequestID != 0 {
				t.Fatalf("promotion = %+v", c)
			}
		case catalog.ChangeRejected:
			if c.RequestID != req.ID || c.Reason != "unmaintained" || c.ActorLabel != reviewer.Subject {
				t.Fatalf("rejection = %+v", c)
			}
		case catalog.ChangeExpired:
			if c.Actor != "" {
				t.Fatalf("expiry has an actor: %+v", c)
			}
		}
	}
	if staging := must(h.cat.FeedChanges(ctx, "staging", t0.Add(-time.Minute), h.now)); len(staging) != 1 || staging[0].Version.Name != "2.0.0" {
		t.Fatalf("staging changes = %+v", staging)
	}
	// The window is half-open and excludes what came before it.
	if late := must(h.cat.FeedChanges(ctx, "prod", t0.Add(2*time.Hour), t0.Add(3*time.Hour))); len(late) != 1 || late[0].Kind != catalog.ChangeRevoked {
		t.Fatalf("window = %+v", late)
	}
}
