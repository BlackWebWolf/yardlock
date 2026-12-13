package cli

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/BlackWebWolf/yardlock/internal/api"
	"github.com/BlackWebWolf/yardlock/internal/core"
)

type monitorCatalog struct {
	*fakeCatalog
	findings []core.MonitorFinding
	accepted []core.AcceptedFinding
}

func (m *monitorCatalog) VersionMonitor(context.Context, core.ID) ([]core.MonitorFinding, []core.AcceptedFinding, error) {
	return m.findings, m.accepted, nil
}

func (m *monitorCatalog) AcceptFinding(_ context.Context, a core.AcceptedFinding) (core.AcceptedFinding, error) {
	m.accepted = append(m.accepted, a)
	m.findings = nil
	return a, nil
}

func TestWhyShowsPendingRevocationAndAcceptRisk(t *testing.T) {
	var mc *monitorCatalog
	h := newHarness(t, func(o *api.Options) {
		mc = &monitorCatalog{fakeCatalog: o.Catalog.(*fakeCatalog)}
		o.Catalog = mc
	})
	id := h.cat.add(core.FormatNPM, "left-pad", "1.3.0", core.StateApproved)
	h.cat.approvals[id] = []core.FeedApproval{{FeedID: 3, FeedName: "prod", VersionID: id, ApprovedAt: t0}}
	due := t0.Add(72 * time.Hour)
	mc.findings = []core.MonitorFinding{{VersionID: id, FeedID: 3, Feed: "prod", ID: "CVE-2026-1", Severity: core.SeverityCritical,
		FirstSeenAt: t0, RevokeDueAt: &due, Pending: true}}

	out := h.ok("alice", "why", "npm", "left-pad", "1.3.0", "--feed", "prod")
	for _, want := range []string{"revocation pending", "2026-", "CVE-2026-1", "yardlock accept-risk 1 --feed prod"} {
		if !strings.Contains(out, want) {
			t.Fatalf("why lacks %q:\n%s", want, out)
		}
	}
	if code, _, _ := h.run("bob", "accept-risk", "1", "--feed", "prod", "--reason", "x"); code != ExitUsage {
		t.Fatalf("missing --finding: exit %d", code)
	}
	out = h.ok("bob", "accept-risk", "1", "--feed", "prod", "--finding", "CVE-2026-1", "--reason", "not reachable")
	if !strings.Contains(out, "Accepted CVE-2026-1") || len(mc.accepted) != 1 || mc.accepted[0].AcceptedBy != "token:bob" {
		t.Fatalf("accept-risk: %s %+v", out, mc.accepted)
	}
	out = h.ok("alice", "why", "npm", "left-pad", "1.3.0", "--feed", "prod")
	if strings.Contains(out, "revocation pending") || !strings.Contains(out, "Accepted findings: CVE-2026-1") {
		t.Fatalf("why after accept:\n%s", out)
	}
}
