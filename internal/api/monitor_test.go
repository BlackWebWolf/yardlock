package api

import (
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/BlackWebWolf/yardlock/internal/core"
)

type monitorCatalog struct {
	*fakeCatalog
	findings []core.MonitorFinding
	accepted []core.AcceptedFinding
}

func (m *monitorCatalog) VersionMonitor(_ context.Context, id core.ID) ([]core.MonitorFinding, []core.AcceptedFinding, error) {
	return m.findings, m.accepted, nil
}

func (m *monitorCatalog) AcceptFinding(_ context.Context, a core.AcceptedFinding) (core.AcceptedFinding, error) {
	for _, x := range m.accepted {
		if x.Feed == a.Feed && x.FindingID == a.FindingID {
			return a, core.ErrAlreadyExists
		}
	}
	m.accepted = append(m.accepted, a)
	return a, nil
}

func TestVersionMonitorAndAcceptFinding(t *testing.T) {
	cat := &monitorCatalog{fakeCatalog: newFakeCatalog()}
	vid := cat.addVersion("1.0.0", core.StateApproved)
	cat.approvals[[2]core.ID{3, vid}] = true
	due := t0.Add(72 * time.Hour)
	cat.findings = []core.MonitorFinding{
		{VersionID: vid, FeedID: 3, Feed: "prod", ID: "CVE-1", Severity: core.SeverityCritical, FirstSeenAt: t0, RevokeDueAt: &due, Pending: true},
		{VersionID: vid, FeedID: 3, Feed: "prod", ID: "CVE-2", Severity: core.SeverityHigh, FirstSeenAt: t0},
	}
	e := newEnv(t, cat, nil)
	path := "/versions/" + itoa(int64(vid))

	var mon struct {
		Findings           []map[string]any `json:"findings"`
		PendingRevocations []struct {
			Feed     string    `json:"feed"`
			Deadline time.Time `json:"deadline"`
			Findings []string  `json:"findings"`
		} `json:"pending_revocations"`
	}
	res := e.do(asUser(bob), "GET", path+"/monitor", nil)
	if res.status != http.StatusOK {
		t.Fatalf("monitor = %d %s", res.status, res.body)
	}
	res.json(t, &mon)
	if len(mon.Findings) != 2 || len(mon.PendingRevocations) != 1 || !mon.PendingRevocations[0].Deadline.Equal(due) ||
		len(mon.PendingRevocations[0].Findings) != 1 || mon.PendingRevocations[0].Findings[0] != "CVE-1" {
		t.Fatalf("monitor = %s", res.body)
	}

	body := map[string]any{"feed": "prod", "finding": "CVE-1", "reason": "not reachable: we never parse untrusted YAML"}
	if res := e.do(asUser(bob), "POST", path+"/accepted-findings", body); res.status != http.StatusForbidden {
		t.Fatalf("non-approver = %d", res.status)
	}
	if res := e.do(asPipeline("42"), "POST", path+"/accepted-findings", body); res.status != http.StatusForbidden {
		t.Fatalf("pipeline = %d", res.status)
	}
	if res := e.do(asUser(alice), "POST", path+"/accepted-findings", map[string]any{"feed": "prod", "finding": "CVE-1", "reason": " "}, true); res.status != http.StatusBadRequest {
		t.Fatalf("blank reason = %d", res.status)
	}
	if res := e.do(asUser(alice), "POST", path+"/accepted-findings", body); res.status != http.StatusCreated {
		t.Fatalf("accept = %d %s", res.status, res.body)
	}
	if res := e.do(asUser(alice), "POST", path+"/accepted-findings", body); res.status != http.StatusConflict {
		t.Fatalf("accept twice = %d", res.status)
	}
	if len(cat.accepted) != 1 || cat.accepted[0].AcceptedBy != alice.Subject || cat.accepted[0].VersionID != vid {
		t.Fatalf("accepted = %+v", cat.accepted)
	}

	res = e.do(asUser(bob), "GET", "/packages/npm/pkg/versions/resolve?version=1.0.0&feed=prod", nil)
	var pf struct {
		Feeds []struct {
			State             string   `json:"state"`
			AcceptedFindings  []string `json:"accepted_findings"`
			PendingRevocation *struct {
				Deadline time.Time `json:"deadline"`
			} `json:"pending_revocation"`
		} `json:"feeds"`
	}
	res.json(t, &pf)
	if len(pf.Feeds) != 1 || pf.Feeds[0].State != "approved" || pf.Feeds[0].PendingRevocation == nil ||
		!pf.Feeds[0].PendingRevocation.Deadline.Equal(due) || len(pf.Feeds[0].AcceptedFindings) != 1 {
		t.Fatalf("preflight = %s", res.body)
	}
}
