//go:build integration

package catalog_test

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/BlackWebWolf/yardlock/internal/core"
	"github.com/BlackWebWolf/yardlock/internal/monitor"
)

func testMonitor(t *testing.T, h *harness) {
	h.exec(`UPDATE feeds SET monitor_revoke_at = 'critical', monitor_revoke_after = '72 hours' WHERE name = 'prod'`)
	h.exec(`UPDATE feeds SET monitor_revoke_at = 'critical' WHERE name = 'staging'`)
	scan := func(v core.Version, at time.Time, fs ...core.Finding) {
		t.Helper()
		ok(t, h.cat.SaveScan(ctx, v.ID, core.ScanVerdict{VersionID: v.ID, Scanner: "osv", Status: core.VerdictWarn,
			Findings: fs, StartedAt: at.Add(-time.Minute), FinishedAt: at}))
	}
	var alerts []monitor.Alert
	process := func() int {
		t.Helper()
		assess := func(_ context.Context, in monitor.Input) (monitor.Result, error) {
			in.Now = h.now
			return monitor.Assess(in), nil
		}
		return must(h.cat.MonitorScanRuns(ctx, 100, assess, func(_ context.Context, a monitor.Alert) error {
			alerts = append(alerts, a)
			return nil
		}))
	}
	crit := func(id string) core.Finding { return core.Finding{ID: id, Severity: core.SeverityCritical, Title: id} }

	v := h.version("4.0.0")
	scan(v, t0.Add(-time.Hour), crit("CVE-OLD"))
	v = h.approve("4.0.0", "staging", "prod")
	if n := process(); n != 1 || len(alerts) != 0 {
		t.Fatalf("pre-approval scan: processed %d, alerts %+v", n, alerts)
	}

	h.now = t0.Add(24 * time.Hour)
	scan(v, h.now, crit("CVE-OLD"), crit("CVE-NEW"), core.Finding{ID: "CVE-MED", Severity: core.SeverityMedium})
	if n := process(); n != 1 || len(alerts) != 2 {
		t.Fatalf("re-scan: processed %d, alerts %+v", n, alerts)
	}
	for _, a := range alerts {
		if len(a.Findings) != 1 || a.Findings[0].ID != "CVE-NEW" {
			t.Fatalf("alert %s findings = %+v", a.Feed.Name, a.Findings)
		}
		want := map[string]string{"prod": "revoke_pending", "staging": "revoke"}[a.Feed.Name]
		if a.Action() != want {
			t.Fatalf("%s action = %s, want %s", a.Feed.Name, a.Action(), want)
		}
	}
	scan(v, h.now.Add(time.Hour), crit("CVE-NEW"))
	if n := process(); n != 1 || len(alerts) != 2 {
		t.Fatalf("repeat scan alerted again: %+v", alerts)
	}

	dues := must(h.cat.DueRevocations(ctx, h.now, 100))
	if len(dues) != 1 || dues[0].Feed != "staging" {
		t.Fatalf("dues = %+v", dues)
	}
	res, revoked, err := h.cat.MonitorRevoke(ctx, v.ID, []core.ID{dues[0].FeedID}, h.now)
	ok(t, err)
	if !revoked || res.Version.State != core.StateApproved || !slices.Equal(res.Decision.Feeds, []string{"staging"}) ||
		res.Decision.Decider.Subject != core.MonitorPrincipal.Subject ||
		!strings.Contains(res.Decision.Reason, "monitor.revoke_at=critical in staging") || !strings.Contains(res.Decision.Reason, "CVE-NEW") {
		t.Fatalf("partial revoke = %v %+v", revoked, res)
	}
	if h.served(v, "staging") || !h.served(v, "prod") {
		t.Fatal("partial revoke closed the wrong feeds")
	}
	if _, again, err := h.cat.MonitorRevoke(ctx, v.ID, []core.ID{dues[0].FeedID}, h.now); err != nil || again {
		t.Fatalf("second revoke = %v %v", again, err)
	}

	ms, acc := both(h.cat.VersionMonitor(ctx, v.ID))
	pending := slices.IndexFunc(ms, func(m core.MonitorFinding) bool { return m.Feed == "prod" && m.ID == "CVE-NEW" })
	if pending < 0 || !ms[pending].Pending || ms[pending].RevokeDueAt == nil || !ms[pending].RevokeDueAt.Equal(h.now.Add(72*time.Hour)) || len(acc) != 0 {
		t.Fatalf("monitor = %+v %+v", ms, acc)
	}
	if _, err := h.cat.AcceptFinding(ctx, core.AcceptedFinding{VersionID: v.ID, Feed: "prod", FindingID: "CVE-NEW", AcceptedBy: "oidc:alice"}); err == nil {
		t.Fatal("accepted without a reason")
	}
	ok2(h.cat.AcceptFinding(ctx, core.AcceptedFinding{VersionID: v.ID, Feed: "prod", FindingID: "CVE-NEW", Reason: "not reachable", AcceptedBy: "oidc:alice"}))
	if _, err := h.cat.AcceptFinding(ctx, core.AcceptedFinding{VersionID: v.ID, Feed: "prod", FindingID: "CVE-NEW", Reason: "again", AcceptedBy: "oidc:alice"}); err == nil {
		t.Fatal("accepted twice")
	}
	if dues := must(h.cat.DueRevocations(ctx, h.now.Add(100*time.Hour), 100)); len(dues) != 0 {
		t.Fatalf("accepted finding still due: %+v", dues)
	}
	ms, acc = both(h.cat.VersionMonitor(ctx, v.ID))
	if ms[pending].Pending || !ms[pending].Accepted || len(acc) != 1 || acc[0].Reason != "not reachable" {
		t.Fatalf("after accept = %+v %+v", ms, acc)
	}
	if e := h.audit.last("finding.accept"); e.Actor != "oidc:alice" {
		t.Fatalf("finding.accept = %+v", e)
	}

	w := h.approve("5.0.0", "prod")
	h.now = t0.Add(48 * time.Hour)
	scan(w, h.now, crit("CVE-W"))
	alerts = nil
	process()
	if len(alerts) != 1 || alerts[0].Action() != "revoke_pending" {
		t.Fatalf("w alerts = %+v", alerts)
	}
	if dues := must(h.cat.DueRevocations(ctx, h.now.Add(71*time.Hour), 100)); len(dues) != 0 {
		t.Fatalf("due before the window ended: %+v", dues)
	}
	h.now = h.now.Add(72 * time.Hour)
	dues = must(h.cat.DueRevocations(ctx, h.now, 100))
	if len(dues) != 1 || dues[0].VersionID != w.ID {
		t.Fatalf("w dues = %+v", dues)
	}
	res, revoked, err = h.cat.MonitorRevoke(ctx, w.ID, []core.ID{dues[0].FeedID}, h.now)
	ok(t, err)
	if !revoked || res.Version.State != core.StateRevoked || h.served(w, "prod") {
		t.Fatalf("full revoke = %+v", res)
	}
	for _, a := range []string{"version.vulnerable", "decision.revoke", "feed.revoke", "finding.accept"} {
		if !slices.Contains(h.audit.actions(), a) {
			t.Errorf("audit lacks %s", a)
		}
	}

	x := h.approve("6.0.0", "prod")
	scan(x, h.now.Add(time.Hour), crit("CVE-X"))
	h.now = h.now.Add(time.Hour)
	process()
	h.exec(`UPDATE feeds SET monitor_revoke_at = 'none' WHERE name = 'prod'`)
	h.now = h.now.Add(80 * time.Hour)
	dues = must(h.cat.DueRevocations(ctx, h.now, 100))
	if len(dues) != 1 {
		t.Fatalf("x dues = %+v", dues)
	}
	ok(t, h.cat.CancelRevocation(ctx, dues[0], "threshold changed"))
	if dues := must(h.cat.DueRevocations(ctx, h.now, 100)); len(dues) != 0 || h.state(x) != core.StateApproved {
		t.Fatalf("cancelled revocation still due: %+v", dues)
	}
}

func both[A, B any](a A, b B, err error) (A, B) {
	if err != nil {
		panic(err)
	}
	return a, b
}

func ok2[T any](_ T, err error) {
	if err != nil {
		panic(err)
	}
}
