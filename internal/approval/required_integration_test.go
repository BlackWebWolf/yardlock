//go:build integration

package approval

import (
	"context"
	"slices"
	"testing"
	"time"

	"github.com/BlackWebWolf/yardlock/internal/core"
	"github.com/BlackWebWolf/yardlock/internal/policy"
)

// F09 promotion re-runs the target policy, so a missing required scanner turns it into a pending item (F11).
func TestPromotionNeedsRequiredScanners(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	rs, errs := policy.CompileFile([]byte(`
required_scanners: {npm: [integrity, osv, npm-heuristics], oci: [integrity, trivy], terraform: [integrity], raw: [integrity], go: [integrity], terraform-module: [integrity], helm: [integrity]}
` + promotionPolicy))
	if errs != nil {
		t.Fatal(errs)
	}
	p := &Promotions{Store: e.cat, Policy: policy.NewEngine(rs, policy.Options{}),
		VerifyScan: func(v core.ScanVerdict) bool { return v.KeyID == "trusted" }}

	v := e.approvedInSandbox(30*24*time.Hour, nil, core.VerdictPass, "trusted")
	res, err := p.Promote(ctx, promotion(v.Version, approver, "staging", "sandbox"))
	must(t, err)
	if res.Pending == nil || e.activeIn(v.Version, "staging") || !slices.Contains(res.Pending.Items[0].Outcome.RuleIDs, core.RuleRequiredMissing) {
		t.Fatalf("osv only promoted: %+v", res)
	}

	v = e.approvedInSandbox(30*24*time.Hour, nil, core.VerdictPass, "trusted")
	must(t, e.cat.SaveScan(ctx, v.ID, core.ScanVerdict{VersionID: v.ID, Digest: v.Digest, Scanner: core.CombinedScanner,
		Status: core.VerdictPass, Summary: "integrity=pass, osv=pass, npm-heuristics=pass", StartedAt: time.Now(), FinishedAt: time.Now(),
		KeyID: "trusted", SignedAt: time.Now(), Signature: make([]byte, 64)}))
	res, err = p.Promote(ctx, promotion(v.Version, approver, "staging", "sandbox"))
	must(t, err)
	if res.Decision == nil || !e.activeIn(v.Version, "staging") {
		t.Fatalf("all required pass not promoted: %+v", res)
	}
}
