package app

import (
	"context"
	"testing"
	"time"

	"github.com/BlackWebWolf/yardlock/internal/core"
	"github.com/BlackWebWolf/yardlock/internal/formats/oci"
	"github.com/BlackWebWolf/yardlock/internal/formats/terraform"
	"github.com/BlackWebWolf/yardlock/internal/telemetry/telemetrytest"
)

// The adapters probe deps.Catalog for optional interfaces; the metered wrapper must keep them.
var (
	_ terraform.H1Store = meteredCatalog{}
	_ oci.TagSource     = meteredCatalog{}
	_ core.Catalog      = meteredCatalog{}
)

func TestDecisionMetrics(t *testing.T) {
	m := telemetrytest.New()
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	h := newDecisionMetrics(m.Meter(), func() time.Time { return now })
	ctx := context.Background()
	req := core.Request{CreatedAt: now.Add(-2 * time.Hour)}
	_ = h.OnRequestCreated(ctx, req)
	_ = h.OnRequestCreated(ctx, core.Request{Kind: core.RequestBreakGlass})
	_ = h.OnDecision(ctx, core.DecisionEvent{Request: &req, Decision: core.Decision{
		Kind: core.DecisionApprove, Decider: core.SystemPrincipal, DecidedAt: now.Add(-110 * time.Minute)}})
	_ = h.OnDecision(ctx, core.DecisionEvent{Request: &req, Decision: core.Decision{
		Kind: core.DecisionReject, Decider: core.Principal{Kind: core.PrincipalUser}}})
	// A revoke has no request: counted, no latency.
	_ = h.OnDecision(ctx, core.DecisionEvent{Decision: core.Decision{Kind: core.DecisionRevoke, Decider: core.Principal{Kind: core.PrincipalUser}}})

	created := m.Points(t, "yardlock.requests.created")
	for _, kind := range []string{"normal", "break_glass"} {
		if p, ok := telemetrytest.Find(created, map[string]string{"kind": kind}); !ok || p.Value != 1 {
			t.Errorf("created %s: %+v", kind, created)
		}
	}
	if len(m.Points(t, "yardlock.decisions")) != 3 {
		t.Errorf("decisions: %+v", m.Points(t, "yardlock.decisions"))
	}
	lat := m.Points(t, "yardlock.decision.latency")
	policy, ok := telemetrytest.Find(lat, map[string]string{"decision": "approve", "decider.kind": "system"})
	if !ok || policy.Sum != 600 {
		t.Errorf("policy latency: %+v (want 600s)", lat)
	}
	human, ok := telemetrytest.Find(lat, map[string]string{"decision": "reject", "decider.kind": "user"})
	if !ok || human.Sum != 7200 {
		t.Errorf("human latency without DecidedAt: %+v (want 7200s from the clock)", lat)
	}
	if _, ok := telemetrytest.Find(lat, map[string]string{"decision": "revoke"}); ok {
		t.Error("revoke recorded a latency")
	}
}

func TestPolicyReloads(t *testing.T) {
	m := telemetrytest.New()
	r := policyReloads(m.Meter())
	r(nil)
	r(context.Canceled)
	r(context.Canceled)
	pts := m.Points(t, "yardlock.policy.reloads")
	if p, _ := telemetrytest.Find(pts, map[string]string{"result": "error"}); p.Value != 2 {
		t.Fatalf("%+v", pts)
	}
}
