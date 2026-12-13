//go:build integration

package catalog_test

import (
	"errors"
	"testing"
	"time"

	"github.com/BlackWebWolf/yardlock/internal/catalog"
	"github.com/BlackWebWolf/yardlock/internal/core"
)

func testScanGate(t *testing.T, h *harness) {
	h.now = t0.Add(72 * time.Hour)
	gated := catalog.New(h.pool, catalog.WithAudit(h.audit.Append), catalog.WithClock(func() time.Time { return h.now }), catalog.WithScanGate())
	approve := func(req core.Request, override bool) (core.DecideResult, error) {
		return gated.Decide(ctx, core.DecideInput{RequestID: req.ID, Kind: core.DecisionApprove, Decider: reviewer, Reason: "ok",
			At: h.now, OverrideScans: override})
	}
	scan := func(v core.Version, finished time.Time) {
		t.Helper()
		ok(t, h.cat.SaveScan(ctx, v.ID, core.ScanVerdict{Scanner: core.CombinedScanner, Status: core.VerdictPass,
			StartedAt: finished.Add(-time.Minute), FinishedAt: finished}))
	}

	run(t, "approval without a scan is refused, the override is audited", func(t *testing.T) {
		req, v := h.chainRequest("7.0.0")
		if got := must(h.cat.GetVersionByID(ctx, v.ID)); got.RequestedAt == nil || !got.RequestedAt.Equal(h.now) {
			t.Fatalf("requested_at = %v", got.RequestedAt)
		}
		scan(v, h.now.Add(-core.VerdictReuseWindow-time.Hour)) // an earlier request's verdict does not count
		if _, err := approve(req, false); !errors.Is(err, core.ErrScansMissing) {
			t.Fatalf("err = %v", err)
		}
		if got := must(h.cat.GetRequest(ctx, req.ID)); got.Items[0].Status != core.ItemPending {
			t.Fatalf("refused approval changed the item: %+v", got.Items[0])
		}
		h.audit.reset()
		must(approve(req, true))
		if e := h.audit.last("decision.approve"); e.Data["override_scans"] != true {
			t.Fatalf("audit = %+v", e)
		}
	})

	run(t, "a scan since the request lets the approval through", func(t *testing.T) {
		req, v := h.chainRequest("7.1.0")
		scan(v, h.now.Add(time.Minute))
		h.audit.reset()
		must(approve(req, false))
		if _, set := h.audit.last("decision.approve").Data["override_scans"]; set {
			t.Fatal("override recorded without being needed")
		}
	})

	run(t, "rejecting needs no scan", func(t *testing.T) {
		req, _ := h.chainRequest("7.2.0")
		must(gated.Decide(ctx, core.DecideInput{RequestID: req.ID, Kind: core.DecisionReject, Decider: reviewer, Reason: "no", At: h.now}))
	})
}
