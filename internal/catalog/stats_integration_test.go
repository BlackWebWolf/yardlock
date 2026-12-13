//go:build integration

package catalog_test

import (
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/BlackWebWolf/yardlock/internal/core"
)

func testRequestKinds(t *testing.T, h *harness) {
	v := h.version("1.0.0")
	v = h.step(v, core.StateDiscovered, core.StateRequested)
	exp := t0.Add(10 * 24 * time.Hour)
	req := must(h.cat.CreateRequest(ctx, core.Request{Requester: requester, Feeds: []string{"prod"}, Kind: core.RequestSeed,
		ExpiresAt: &exp, Reason: "seed", Items: []core.RequestItem{{VersionID: v.ID}}}))
	if req.Kind != core.RequestSeed || req.ExpiresAt == nil || !req.ExpiresAt.Equal(exp) {
		t.Fatalf("seed request = %+v", req)
	}
	h.step(v, core.StateRequested, core.StateQuarantined)
	h.step(must(h.cat.GetVersionByID(ctx, v.ID)), core.StateQuarantined, core.StateNeedsReview)
	res := must(h.cat.Decide(ctx, core.DecideInput{RequestID: req.ID, Kind: core.DecisionApprove, Decider: reviewer, Reason: "ok"}))
	if got := res.Items[0].Version.ExpiresAt; got == nil || !got.Equal(exp) {
		t.Fatalf("seed approval expiry = %v, want %v", got, exp)
	}

	// A request expiry later than the feed default is capped by the default.
	w := h.version("2.0.0")
	w = h.step(w, core.StateDiscovered, core.StateRequested)
	far := t0.Add(1000 * 24 * time.Hour)
	req = must(h.cat.CreateRequest(ctx, core.Request{Requester: requester, Feeds: []string{"sandbox"}, Kind: core.RequestSeed,
		ExpiresAt: &far, Items: []core.RequestItem{{VersionID: w.ID}}}))
	h.setState(w, core.StateNeedsReview)
	res = must(h.cat.Decide(ctx, core.DecideInput{RequestID: req.ID, Kind: core.DecisionApprove, Decider: reviewer, Reason: "ok"}))
	if got := res.Items[0].Version.ExpiresAt; got == nil || !got.Equal(t0.Add(30*24*time.Hour)) {
		t.Fatalf("capped expiry = %v", got)
	}

	x := h.version("3.0.0")
	if _, err := h.cat.CreateRequest(ctx, core.Request{Requester: requester, Feeds: []string{"prod"}, Kind: core.RequestBreakGlass,
		Reason: " ", Items: []core.RequestItem{{VersionID: x.ID}}}); !errors.Is(err, core.ErrInvalid) {
		t.Fatalf("break_glass without reason: %v", err)
	}
	if _, err := h.cat.CreateRequest(ctx, core.Request{Requester: requester, Feeds: []string{"prod"}, Kind: "urgent",
		Items: []core.RequestItem{{VersionID: x.ID}}}); !errors.Is(err, core.ErrInvalid) {
		t.Fatalf("unknown kind: %v", err)
	}
	h.audit.reset()
	bg := must(h.cat.CreateRequest(ctx, core.Request{Requester: requester, Feeds: []string{"prod"}, Kind: core.RequestBreakGlass,
		Reason: "INC-7", Items: []core.RequestItem{{VersionID: x.ID}}}))
	if a := h.audit.actions(); !slices.Equal(a, []string{"request.create", "request.break_glass"}) {
		t.Fatalf("audit = %v", a)
	}
	if bg.Kind != core.RequestBreakGlass || bg.ExpiresAt != nil {
		t.Fatalf("break_glass = %+v", bg)
	}
	plain := must(h.cat.CreateRequest(ctx, core.Request{Requester: requester, Feeds: []string{"prod"},
		Items: []core.RequestItem{{VersionID: x.ID}}}))
	if plain.Kind != core.RequestNormal {
		t.Fatalf("default kind = %q", plain.Kind)
	}
	h.setState(x, core.StateNeedsReview)
	if _, err := h.cat.Decide(ctx, core.DecideInput{RequestID: bg.ID, Kind: core.DecisionApprove, Decider: requester, Reason: "me"}); !errors.Is(err, core.ErrSelfApproval) {
		t.Fatalf("break_glass self approval: %v", err)
	}
}

func testLastPulled(t *testing.T, h *harness) {
	a, b, c := h.version("1.0.0"), h.version("1.0.1"), h.version("1.0.2")
	ok(t, h.cat.LogPull(ctx, core.PullRecord{At: t0, Feed: "staging", VersionID: a.ID, Client: "gitlab:project/1", Served: true}))
	ok(t, h.cat.LogPull(ctx, core.PullRecord{At: t0.Add(time.Hour), Feed: "prod", VersionID: a.ID, Client: "oidc:bob", Served: true}))
	ok(t, h.cat.LogPull(ctx, core.PullRecord{At: t0.Add(2 * time.Hour), Feed: "prod", VersionID: a.ID, Client: "oidc:eve", Served: false}))
	ok(t, h.cat.LogPull(ctx, core.PullRecord{At: t0, Feed: "prod", VersionID: b.ID, Served: true}))
	ok(t, h.cat.LogPull(ctx, core.PullRecord{At: t0, Feed: "prod", VersionID: c.ID, Served: false}))
	got := must(h.cat.LastPulled(ctx, []core.ID{a.ID, b.ID, c.ID}))
	if len(got) != 2 {
		t.Fatalf("last pulled = %+v", got)
	}
	if p := got[a.ID]; !p.At.Equal(t0.Add(time.Hour)) || p.Principal != "oidc:bob" || p.Feed != "prod" {
		t.Fatalf("a = %+v", p)
	}
	if p := got[b.ID]; p.Principal != "" || p.Feed != "prod" {
		t.Fatalf("b = %+v", p)
	}
	if got := must(h.cat.LastPulled(ctx, nil)); len(got) != 0 {
		t.Fatalf("empty = %v", got)
	}
}

func testBlockedFetches(t *testing.T, h *harness) {
	lp := core.PackageRef{Format: core.FormatNPM, Name: "left-pad"}
	for i, cl := range []string{"oidc:a", "oidc:b", "", "oidc:a"} {
		ok(t, h.cat.LogBlocked(ctx, core.BlockedRecord{At: t0.Add(time.Duration(i) * time.Minute), Feed: "prod", Ref: lp, Version: "1.3.0", Client: cl}))
	}
	ok(t, h.cat.LogBlocked(ctx, core.BlockedRecord{At: t0, Feed: "prod", Ref: core.PackageRef{Format: core.FormatOCI, Name: "alpine"}, Version: "3.20"}))
	ok(t, h.cat.LogBlocked(ctx, core.BlockedRecord{At: t0.Add(-48 * time.Hour), Feed: "staging", Ref: lp, Version: "1.3.0"}))
	if err := h.cat.LogBlocked(ctx, core.BlockedRecord{Feed: "prod", Ref: core.PackageRef{Format: "bogus", Name: "x"}}); !errors.Is(err, core.ErrInvalid) {
		t.Fatalf("invalid record: %v", err)
	}
	got := must(h.cat.MostBlocked(ctx, core.BlockedFilter{Feed: "prod"}))
	if len(got) != 2 || got[0].Ref != lp || got[0].Count != 4 || got[0].Principals != 2 ||
		!got[0].FirstAt.Equal(t0) || !got[0].LastAt.Equal(t0.Add(3*time.Minute)) || got[1].Ref.Name != "alpine" {
		t.Fatalf("prod = %+v", got)
	}
	if got := must(h.cat.MostBlocked(ctx, core.BlockedFilter{Since: t0.Add(-time.Hour)})); len(got) != 2 {
		t.Fatalf("since = %+v", got)
	}
	if got := must(h.cat.MostBlocked(ctx, core.BlockedFilter{Limit: 1})); len(got) != 1 || got[0].Count != 4 {
		t.Fatalf("limit = %+v", got)
	}

	sp := core.PackageRef{Format: core.FormatRaw, Name: "shadow-tool"}
	for i, ci := range [][2]string{{"acme/api", "11"}, {"acme/web", "12"}, {"acme/api", "13"}, {"", ""}} {
		ok(t, h.cat.LogBlocked(ctx, core.BlockedRecord{At: t0.Add(time.Duration(i) * time.Minute), Feed: "dev", Ref: sp, Version: "2.0.0",
			WouldBlock: true, CIProject: ci[0], CIPipeline: ci[1]}))
	}
	sh := must(h.cat.MostBlocked(ctx, core.BlockedFilter{WouldBlock: true}))
	if len(sh) != 1 || sh[0].Ref != sp || !sh[0].WouldBlock || sh[0].Count != 4 ||
		!slices.Equal(sh[0].Projects, []string{"acme/api", "acme/web"}) || !slices.Equal(sh[0].Pipelines, []string{"11", "12", "13"}) {
		t.Fatalf("shadow = %+v", sh)
	}
	if got := must(h.cat.MostBlocked(ctx, core.BlockedFilter{Feed: "prod"})); len(got) != 2 || got[0].WouldBlock {
		t.Fatalf("enforce rows polluted: %+v", got)
	}
}

func testListAuditEvents(t *testing.T, h *harness) {
	v := h.approve("1.0.0", "prod")
	req := must(h.cat.CreateRequest(ctx, core.Request{Requester: requester, Feeds: []string{"prod"}, Kind: core.RequestBreakGlass,
		Reason: "INC", Items: []core.RequestItem{{VersionID: v.ID}}}))
	all, next, err := h.cat.ListAuditEvents(ctx, core.AuditFilter{})
	ok(t, err)
	if next != "" || len(all) != h.count(`SELECT count(*) FROM audit_events`) || all[0].Seq < all[len(all)-1].Seq {
		t.Fatalf("all = %d events, next %q", len(all), next)
	}
	if all[0].Hash == nil || all[0].Data == nil {
		t.Fatalf("event = %+v", all[0])
	}
	var seqs []int64
	cursor := ""
	for {
		page, n, err := h.cat.ListAuditEvents(ctx, core.AuditFilter{Page: core.Page{Limit: 3, Cursor: cursor}})
		ok(t, err)
		for _, e := range page {
			seqs = append(seqs, e.Seq)
		}
		if cursor = n; cursor == "" {
			break
		}
	}
	if len(seqs) != len(all) {
		t.Fatalf("paged %d of %d", len(seqs), len(all))
	}
	var asc []int64
	cursor = ""
	for {
		page, n, err := h.cat.ListAuditEvents(ctx, core.AuditFilter{Oldest: true, Page: core.Page{Limit: 3, Cursor: cursor}})
		ok(t, err)
		for _, e := range page {
			asc = append(asc, e.Seq)
		}
		if cursor = n; cursor == "" {
			break
		}
	}
	if !slices.IsSorted(asc) || len(asc) != len(all) || asc[0] != all[len(all)-1].Seq {
		t.Fatalf("oldest first = %v", asc)
	}
	bg := must2(h.cat.ListAuditEvents(ctx, core.AuditFilter{Action: "request.break_glass"}))
	if len(bg) != 1 || bg[0].Actor != requester.Subject {
		t.Fatalf("break_glass = %+v", bg)
	}
	byReq := must2(h.cat.ListAuditEvents(ctx, core.AuditFilter{RequestID: req.ID}))
	if len(byReq) != 2 {
		t.Fatalf("by request = %+v", byReq)
	}
	byVer := must2(h.cat.ListAuditEvents(ctx, core.AuditFilter{VersionID: v.ID, Actor: reviewer.Subject}))
	if len(byVer) == 0 || !slices.ContainsFunc(byVer, func(e core.AuditEvent) bool { return e.Action == "decision.approve" }) {
		t.Fatalf("by version = %+v", byVer)
	}
	for _, e := range byVer {
		if e.Actor != reviewer.Subject || !strings.HasPrefix(e.Subject, "version:npm:lodash@1.0.0") {
			t.Fatalf("by version leaked %+v", e)
		}
	}
	if got := must2(h.cat.ListAuditEvents(ctx, core.AuditFilter{From: t0.Add(time.Hour)})); len(got) != 0 {
		t.Fatalf("from = %+v", got)
	}
	if got := must2(h.cat.ListAuditEvents(ctx, core.AuditFilter{To: t0.Add(time.Microsecond)})); len(got) != len(all) {
		t.Fatalf("to = %d", len(got))
	}
	if _, _, err := h.cat.ListAuditEvents(ctx, core.AuditFilter{VersionID: 99999}); !errors.Is(err, core.ErrNotFound) {
		t.Fatalf("missing version: %v", err)
	}
}

func testExpiringAndRecentScans(t *testing.T, h *harness) {
	a := h.approve("1.0.0", "prod")
	b := h.approve("2.0.0", "sandbox")
	h.version("3.0.0")
	got := must(h.cat.ExpiringVersions(ctx, "", t0.Add(60*24*time.Hour), 0))
	if len(got) != 1 || got[0].ID != b.ID {
		t.Fatalf("within 60d = %+v", got)
	}
	got = must(h.cat.ExpiringVersions(ctx, "", t0.Add(400*24*time.Hour), 0))
	if len(got) != 2 || got[0].ID != b.ID || got[1].ID != a.ID {
		t.Fatalf("within 400d = %+v", got)
	}
	if got := must(h.cat.ExpiringVersions(ctx, "prod", t0.Add(400*24*time.Hour), 0)); len(got) != 1 || got[0].ID != a.ID {
		t.Fatalf("prod = %+v", got)
	}

	ok(t, h.cat.SaveScan(ctx, a.ID, core.ScanVerdict{Scanner: "osv", Status: core.VerdictFail, StartedAt: t0, FinishedAt: t0,
		Findings: []core.Finding{{ID: "CVE-1", Severity: core.SeverityMedium}, {ID: "CVE-2", Severity: core.SeverityCritical}}}))
	ok(t, h.cat.SaveScan(ctx, b.ID, core.ScanVerdict{Scanner: "osv", Status: core.VerdictPass, StartedAt: t0, FinishedAt: t0.Add(time.Minute)}))
	ok(t, h.cat.SaveScan(ctx, b.ID, core.ScanVerdict{Scanner: "tarball", Status: core.VerdictError, StartedAt: t0, FinishedAt: t0.Add(2 * time.Minute)}))
	scans := must(h.cat.RecentScans(ctx, core.ScanFilter{Statuses: []core.VerdictStatus{core.VerdictFail, core.VerdictError}}))
	if len(scans) != 2 || scans[0].Scanner != "tarball" || scans[1].Findings != 2 || scans[1].MaxSeverity != core.SeverityCritical ||
		scans[1].Key.Version != "1.0.0" || scans[1].Key.Ref.Name != "lodash" {
		t.Fatalf("scans = %+v", scans)
	}
	if got := must(h.cat.RecentScans(ctx, core.ScanFilter{Since: t0.Add(30 * time.Second)})); len(got) != 2 {
		t.Fatalf("since = %+v", got)
	}
	if got := must(h.cat.RecentScans(ctx, core.ScanFilter{Limit: 1})); len(got) != 1 {
		t.Fatalf("limit = %+v", got)
	}
}

func must2[T any](v T, _ string, err error) T { return must(v, err) }
