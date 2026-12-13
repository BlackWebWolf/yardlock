package monitor

import (
	"testing"
	"time"

	"github.com/BlackWebWolf/yardlock/internal/core"
)

var t0 = time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)

func verdict(at time.Time, fs ...core.Finding) core.ScanVerdict {
	return core.ScanVerdict{VersionID: 1, Status: core.VerdictWarn, FinishedAt: at, Findings: fs}
}

func fnd(id string, s core.Severity) core.Finding {
	return core.Finding{ID: id, Severity: s, Title: id}
}

func feed(id core.ID, name string, m core.FeedMonitor) core.Feed {
	return core.Feed{ID: id, Name: name, Monitor: m}
}

func input(run core.ScanVerdict, history []core.ScanVerdict, feeds ...FeedApproval) Input {
	return Input{Version: core.Version{ID: 1}, RunID: 9, Run: run, History: append(history, run), Feeds: feeds,
		Accepted: map[Key]bool{}, Now: t0.Add(10 * 24 * time.Hour)}
}

func TestBaselineFindingsNeverTrigger(t *testing.T) {
	approval := verdict(t0, fnd("CVE-OLD", core.SeverityCritical))
	run := verdict(t0.Add(48*time.Hour), fnd("CVE-OLD", core.SeverityCritical), fnd("CVE-NEW", core.SeverityHigh), fnd("CVE-LOW", core.SeverityLow))
	prod := FeedApproval{Feed: feed(1, "prod", core.DefaultFeedMonitor()), ApprovedAt: t0.Add(time.Hour)}
	res := Assess(input(run, []core.ScanVerdict{approval}, prod))
	if len(res.Upserts) != 2 {
		t.Fatalf("upserts = %+v", res.Upserts)
	}
	if len(res.Alerts) != 1 || len(res.Alerts[0].Findings) != 1 || res.Alerts[0].Findings[0].ID != "CVE-NEW" {
		t.Fatalf("alerts = %+v", res.Alerts)
	}
	if a := res.Alerts[0]; a.Action() != "notify" || a.RevokeDueAt != nil {
		t.Fatalf("default monitor revoked: %+v", a)
	}
	for _, u := range res.Upserts {
		if u.ID == "CVE-LOW" && u.NotifiedAt != nil {
			t.Fatal("below notify_at was notified")
		}
	}
}

func TestNoRepeatAndEscalation(t *testing.T) {
	prod := FeedApproval{Feed: feed(1, "prod", core.DefaultFeedMonitor()), ApprovedAt: t0}
	first := Assess(input(verdict(t0.Add(24*time.Hour), fnd("CVE-1", core.SeverityHigh), fnd("CVE-2", core.SeverityMedium)), nil, prod))
	if len(first.Alerts) != 1 || len(first.Upserts) != 2 {
		t.Fatalf("first = %+v", first)
	}
	in := input(verdict(t0.Add(48*time.Hour), fnd("CVE-1", core.SeverityHigh), fnd("CVE-2", core.SeverityMedium)), nil, prod)
	in.Known = first.Upserts
	if again := Assess(in); len(again.Alerts) != 0 || len(again.Upserts) != 0 {
		t.Fatalf("nightly repeat: %+v", again)
	}
	in = input(verdict(t0.Add(72*time.Hour), fnd("CVE-1", core.SeverityHigh), fnd("CVE-2", core.SeverityCritical)), nil, prod)
	in.Known = first.Upserts
	esc := Assess(in)
	if len(esc.Alerts) != 1 || esc.Alerts[0].Findings[0].ID != "CVE-2" || esc.Alerts[0].Findings[0].Severity != core.SeverityCritical {
		t.Fatalf("escalation = %+v", esc)
	}
}

func TestRevokePendingShadowAndAccepted(t *testing.T) {
	m := core.FeedMonitor{NotifyAt: core.SeverityHigh, RevokeAt: core.SeverityCritical, RevokeAfter: 72 * time.Hour}
	prod := FeedApproval{Feed: feed(1, "prod", m), ApprovedAt: t0}
	sandbox := FeedApproval{Feed: feed(2, "sandbox", m), ApprovedAt: t0, Shadow: true}
	now := core.FeedMonitor{RevokeAt: core.SeverityHigh}
	staging := FeedApproval{Feed: feed(3, "staging", now), ApprovedAt: t0}
	late := FeedApproval{Feed: feed(4, "late", m), ApprovedAt: t0.Add(100 * time.Hour)}
	run := verdict(t0.Add(48*time.Hour), fnd("CVE-9", core.SeverityCritical), fnd("CVE-10", core.SeverityCritical))
	in := input(run, nil, prod, sandbox, staging, late)
	in.Accepted[Key{1, "CVE-10"}] = true
	in.Accepted[Key{2, "CVE-10"}] = true
	in.Accepted[Key{3, "CVE-10"}] = true
	res := Assess(in)
	by := map[string]Alert{}
	for _, a := range res.Alerts {
		by[a.Feed.Name] = a
	}
	if _, ok := by["late"]; ok {
		t.Fatal("run before the approval alerted")
	}
	p := by["prod"]
	if p.Action() != "revoke_pending" || !p.RevokeDueAt.Equal(in.Now.Add(72*time.Hour)) || len(p.Findings) != 1 || p.Findings[0].ID != "CVE-9" {
		t.Fatalf("prod = %+v", p)
	}
	if s := by["sandbox"]; s.Action() != "would_revoke" || s.RevokeDueAt != nil || s.Findings[0].WouldRevokeAt == nil {
		t.Fatalf("sandbox = %+v", s)
	}
	if s := by["staging"]; s.Action() != "revoke" || !s.RevokeDueAt.Equal(in.Now) {
		t.Fatalf("staging = %+v", s)
	}
	for _, u := range res.Upserts {
		if u.ID == "CVE-10" && (u.NotifiedAt != nil || u.RevokeDueAt != nil) {
			t.Fatalf("accepted finding acted on: %+v", u)
		}
	}
}

func TestRevocable(t *testing.T) {
	feeds := map[core.ID]core.Feed{
		1: feed(1, "prod", core.FeedMonitor{RevokeAt: core.SeverityCritical}),
		2: feed(2, "sandbox", core.FeedMonitor{RevokeAt: core.SeverityCritical}),
		3: feed(3, "staging", core.FeedMonitor{}),
	}
	crit := []core.MonitorFinding{{ID: "CVE-1", Severity: core.SeverityCritical}}
	dues := []Due{{VersionID: 1, FeedID: 1, Findings: crit}, {VersionID: 1, FeedID: 2, Findings: crit}, {VersionID: 1, FeedID: 3, Findings: crit}}
	revoke, cancel := Revocable(dues, feeds, func(f core.Feed) bool { return f.Name == "sandbox" })
	if len(revoke) != 1 || revoke[0].FeedID != 1 || len(cancel) != 2 {
		t.Fatalf("revoke = %+v cancel = %+v", revoke, cancel)
	}
}
