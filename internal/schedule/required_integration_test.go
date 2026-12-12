//go:build integration

package schedule_test

import (
	"slices"
	"testing"
	"time"

	"github.com/BlackWebWolf/yardlock/internal/core"
	"github.com/BlackWebWolf/yardlock/internal/policy"
)

const holdPolicy = `
required_scanners: {npm: [integrity, osv, npm-heuristics], oci: [integrity, trivy], terraform: [integrity], raw: [integrity], terraform-module: [integrity]}
rules:
  - {id: young, when: {age: {max: feed}}, action: hold}
  - {id: clean, when: {scan: {status: [pass]}}, action: auto-approve}
default: {action: review}
`

// Hold expiry re-runs the real policy: a missing required scanner sends the item to review (F11).
func TestHoldExpiryNeedsRequiredScanners(t *testing.T) {
	e := setup(t)
	rs, errs := policy.CompileFile([]byte(holdPolicy))
	if errs != nil {
		t.Fatal(errs)
	}
	e.s.Policy = policy.NewEngine(rs, policy.Options{})
	hold := t0.Add(7 * 24 * time.Hour)
	run := func(summary string) (core.Version, core.RequestItem) {
		t.Helper()
		e.now = t0
		v, item := e.quarantined(t0, "prod")
		e.check(e.cat.SaveScan(ctx, v.ID, core.ScanVerdict{VersionID: v.ID, Scanner: core.CombinedScanner, Status: core.VerdictPass,
			Summary: summary, StartedAt: t0, FinishedAt: t0}))
		e.check(e.cat.SetItemOutcome(ctx, item.ID, core.Outcome{Kind: core.OutcomeHold, Until: &hold}))
		e.now = hold
		e.check(e.s.HandleHold(ctx, core.Job{Kind: core.JobRecheckHold, RequestItemID: item.ID, VersionID: v.ID}))
		req, err := e.cat.GetRequest(ctx, item.RequestID)
		e.check(err)
		return v, req.Items[0]
	}

	v, item := run("integrity=pass")
	if e.state(v) != core.StateNeedsReview || item.Outcome == nil || !slices.Contains(item.Outcome.RuleIDs, core.RuleRequiredMissing) {
		t.Fatalf("integrity only: state %s outcome %+v", e.state(v), item.Outcome)
	}

	v, item = run("integrity=pass, osv=pass, npm-heuristics=pass")
	if e.state(v) != core.StateApproved || item.Outcome.Kind != core.OutcomeAutoApprove {
		t.Fatalf("all required pass: state %s outcome %+v", e.state(v), item.Outcome)
	}
}
