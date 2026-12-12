package cli

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/BlackWebWolf/yardlock/internal/core"
)

func TestExitCodeAndWait(t *testing.T) {
	h := newHarness(t)
	h.cat.add(core.FormatNPM, "left-pad", "1.3.0", core.StateNeedsReview)
	h.cat.add(core.FormatNPM, "is-odd", "3.0.1", core.StateNeedsReview)

	if code, _, _ := h.run("alice", "request", "pkg", "npm", "left-pad", "1.3.0", "--feed", "prod", "--reason", "x"); code != 0 {
		t.Fatalf("request without --exit-code: exit %d", code)
	}
	if code, _, _ := h.run("alice", "request", "pkg", "npm", "is-odd", "3.0.1", "--feed", "prod", "--reason", "x", "--exit-code"); code != ExitPending {
		t.Fatalf("pending request: exit %d", code)
	}
	if code, _, _ := h.run("alice", "status", "101"); code != 0 {
		t.Fatalf("status without --exit-code: exit %d", code)
	}
	if code, _, _ := h.run("alice", "status", "101", "--exit-code"); code != ExitPending {
		t.Fatalf("pending status: exit %d", code)
	}
	if code, _, _ := h.run("alice", "why", "npm", "left-pad", "1.3.0", "--feed", "prod", "--exit-code"); code != ExitPending {
		t.Fatalf("pending why: exit %d", code)
	}
	code, out, errw := h.run("alice", "status", "101", "--wait=40ms", "--json")
	if code != ExitPending || !strings.Contains(errw, "still undecided") || !strings.Contains(out, `"id": 101`) {
		t.Fatalf("wait timeout: exit %d\n%s\n%s", code, out, errw)
	}

	go func() {
		time.Sleep(50 * time.Millisecond)
		_, _ = h.cat.Decide(context.Background(), core.DecideInput{RequestID: 101, Kind: core.DecisionApprove, Feeds: []string{"prod"},
			Decider: core.Principal{Subject: "token:bob"}, Reason: "ok", At: t0})
	}()
	code, out, errw = h.run("alice", "status", "101", "--wait", "--exit-code")
	if code != 0 || !strings.Contains(out, "approved") {
		t.Fatalf("wait until approved: exit %d\n%s\n%s", code, out, errw)
	}
	if code, _, _ := h.run("alice", "why", "npm", "left-pad", "1.3.0", "--feed", "prod", "--wait=1s", "--exit-code"); code != 0 {
		t.Fatalf("approved why: exit %d", code)
	}
	if code, _, _ := h.run("alice", "why", "npm", "left-pad", "1.3.0", "--feed", "prod", "--feed", "staging", "--exit-code"); code != ExitNotInstallable {
		t.Fatalf("not in staging: exit %d", code)
	}
	if code, _, _ := h.run("alice", "why", "npm", "never-seen", "1.0.0", "--feed", "prod", "--exit-code"); code != ExitNotInstallable {
		t.Fatalf("unknown version: exit %d", code)
	}

	h.ok("bob", "reject", "103", "--reason", "no")
	if code, _, _ := h.run("alice", "status", "103", "--exit-code", "--wait"); code != ExitNotInstallable {
		t.Fatalf("rejected status: exit %d", code)
	}
	if code, _, _ := h.run("alice", "status", "101", "--wait=bogus"); code != ExitUsage {
		t.Fatalf("bad --wait: exit %d", code)
	}
}

func TestRequestWait(t *testing.T) {
	h := newHarness(t)
	h.cat.add(core.FormatNPM, "left-pad", "1.3.0", core.StateNeedsReview)
	go func() {
		for range 200 {
			time.Sleep(10 * time.Millisecond)
			if _, err := h.cat.Decide(context.Background(), core.DecideInput{RequestID: 101, Kind: core.DecisionApprove, Feeds: []string{"prod"},
				Decider: core.Principal{Subject: "token:bob"}, Reason: "ok", At: t0}); err == nil {
				return
			}
		}
	}()
	code, out, errw := h.run("alice", "request", "pkg", "npm", "left-pad", "1.3.0", "--feed", "prod", "--reason", "x", "--wait=5s", "--exit-code", "--json")
	var rqs []request
	if err := json.Unmarshal([]byte(out), &rqs); err != nil || code != 0 || len(rqs) != 1 || rqs[0].outcome() != "approved" {
		t.Fatalf("request --wait: exit %d %v\n%s\n%s", code, err, out, errw)
	}
}

func TestStatusFindingsAndExportTags(t *testing.T) {
	h := newHarness(t)
	id := h.cat.add(core.FormatOCI, "docker.io/library/alpine", "sha256:"+strings.Repeat("a", 64), core.StateNeedsReview)
	h.cat.aliases = []core.VersionAlias{{PackageID: h.cat.version(id).PackageID, Alias: "3.20", VersionID: id}}
	h.cat.findings = []core.Finding{{ID: "CVE-2026-0001", Severity: core.SeverityHigh, Title: "overflow in libfoo", Location: "lib/apk/db/installed"}}
	h.ok("alice", "request", "pkg", "oci", "docker.io/library/alpine", "sha256:"+strings.Repeat("a", 64), "--feed", "prod", "--reason", "base image")

	if out := h.ok("alice", "status", "101"); strings.Contains(out, "CVE-2026-0001") {
		t.Fatalf("findings listed without --findings:\n%s", out)
	}
	out := h.ok("alice", "status", "101", "--findings")
	for _, want := range []string{"FINDING IN", "osv", "CVE-2026-0001", "high", "lib/apk/db/installed", "overflow in libfoo"} {
		if !strings.Contains(out, want) {
			t.Fatalf("status --findings lacks %q:\n%s", want, out)
		}
	}

	h.ok("bob", "approve", "101", "--reason", "ok")
	var rows []exportRow
	if err := json.Unmarshal([]byte(h.ok("alice", "export", "--feed", "prod", "--format", "json")), &rows); err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || len(rows[0].Tags) != 1 || rows[0].Tags[0] != "3.20" {
		t.Fatalf("export rows: %+v", rows)
	}
}

func TestMCPCheckVersionNextAction(t *testing.T) {
	h := newHarness(t)
	id := h.cat.add(core.FormatNPM, "lodash", "4.17.21", core.StateApproved)
	h.cat.approvals[id] = []core.FeedApproval{{FeedID: 3, FeedName: "prod", VersionID: id, ApprovedAt: t0}}
	h.cat.add(core.FormatNPM, "lodash", "4.17.22", core.StateNeedsReview)
	h.cat.add(core.FormatNPM, "event-stream", "3.3.6", core.StateRevoked)
	h.cat.decisions = append(h.cat.decisions, core.Decision{VersionID: 3, Kind: core.DecisionRevoke,
		Decider: core.Principal{Subject: "token:bob"}, Reason: "malicious", DecidedAt: t0})
	h.ok("alice", "request", "pkg", "npm", "lodash", "4.17.22", "--feed", "prod", "--reason", "x")

	res := h.mcpSession("alice", []string{"--feed", "prod"},
		call(1, "check_version", map[string]any{"format": "npm", "name": "lodash", "version": "4.17.21"}),
		call(2, "check_version", map[string]any{"format": "npm", "name": "lodash", "version": "4.17.22"}),
		call(3, "check_version", map[string]any{"format": "npm", "name": "lodash", "version": "5.0.0"}),
		call(4, "check_version", map[string]any{"format": "npm", "name": "event-stream", "version": "3.3.6"}),
	)
	for i, want := range []struct {
		state, next string
		installable bool
		decided     bool
	}{
		{"approved", "install", true, true},
		{"pending", "wait_for_decision", false, false},
		{"unknown", "request", false, true},
		{"revoked", "pick_another_version", false, true},
	} {
		sc, isErr := toolResult(t, res[i+1])
		if isErr || sc["state"] != want.state || sc["next_action"] != want.next || sc["installable"] != want.installable || sc["decided"] != want.decided {
			t.Errorf("check %d: %v", i+1, sc)
		}
	}
}
