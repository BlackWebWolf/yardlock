package pipeline

import (
	"context"
	"testing"

	"github.com/BlackWebWolf/yardlock/internal/core"
	"github.com/BlackWebWolf/yardlock/internal/telemetry/telemetrytest"
)

func TestOutcomeMetrics(t *testing.T) {
	r := telemetrytest.New()
	m := NewMetrics(r.Meter())
	ctx := context.Background()
	m.outcome(ctx, core.FormatNPM, core.Outcome{Kind: core.OutcomeNeedsReview, RuleIDs: []string{core.RuleScanTimeout, "prod.review-majors"}})
	m.outcome(ctx, core.FormatNPM, core.Outcome{Kind: core.OutcomeAutoApprove})
	var nilMetrics *Metrics
	nilMetrics.outcome(ctx, core.FormatNPM, core.Outcome{Kind: core.OutcomeReject})

	if p, ok := telemetrytest.Find(r.Points(t, "yardlock.pipeline.outcomes"), map[string]string{"format": "npm", "outcome": "needs_review"}); !ok || p.Value != 1 {
		t.Error("needs_review outcome missing")
	}
	rules := r.Points(t, "yardlock.pipeline.rule_hits")
	if len(rules) != 2 {
		t.Fatalf("rule hits: %+v", rules)
	}
	if _, ok := telemetrytest.Find(rules, map[string]string{"rule": core.RuleScanTimeout, "outcome": "needs_review"}); !ok {
		t.Errorf("scan timeout rule missing: %+v", rules)
	}
}
