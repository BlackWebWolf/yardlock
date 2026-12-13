//go:build integration

package pipeline_test

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/BlackWebWolf/yardlock/internal/core"
	"github.com/BlackWebWolf/yardlock/internal/policy"
)

func standardPolicy(t *testing.T, gate bool) core.PolicyEngine {
	t.Helper()
	data, err := os.ReadFile("../../examples/policy/standard.yaml")
	if err != nil {
		t.Fatal(err)
	}
	src := string(data)
	if gate {
		src = strings.Replace(src, "    # seed: {groups: [yardlock-seeders], until: 2027-01-31}", "    seed: {groups: [yardlock-seeders]}", 1)
	}
	rs, errs := policy.CompileFile([]byte(src))
	if errs != nil {
		t.Fatal(errs)
	}
	return policy.NewEngine(rs, policy.Options{Baseline: func(context.Context, core.Feed, core.PackageRef) ([]string, error) { return nil, nil }})
}

// seedLockfile files one seed request for n raw tools already in use and runs each item through fetch, a fake signed
// scan and policy. Every fifth tool has a high finding. It returns the request and the auto-approved and review counts.
func (e *env) seedLockfile(requester core.Principal, n int) (core.Request, int, int) {
	e.t.Helper()
	published := time.Now().Add(-200 * 24 * time.Hour)
	var items []core.RequestItem
	for i := range n {
		e.seq++
		ref := core.PackageRef{Format: core.FormatRaw, Name: fmt.Sprintf("acme/seed%d", e.seq)}
		if _, err := e.cat.UpsertPackage(ctx, ref, "https://up.test"); err != nil {
			e.t.Fatal(err)
		}
		v, err := e.cat.DiscoverVersion(ctx, core.Version{Ref: ref, Name: fmt.Sprintf("1.%d.0", i), UpstreamPublishedAt: &published})
		if err != nil {
			e.t.Fatal(err)
		}
		items = append(items, core.RequestItem{VersionID: v.ID})
	}
	r, err := e.cat.CreateRequest(ctx, core.Request{Requester: requester, Feeds: []string{"prod"}, Kind: core.RequestSeed,
		Reason: "seed", Items: items})
	if err != nil {
		e.t.Fatal(err)
	}
	auto, review := 0, 0
	for i, it := range r.Items {
		job := core.Job{VersionID: it.VersionID, RequestItemID: it.ID}
		job.Kind = core.JobFetch
		if err := e.p.HandleFetch(ctx, job); err != nil {
			e.t.Fatal(err)
		}
		cur, err := e.cat.GetVersionByID(ctx, it.VersionID)
		if err != nil {
			e.t.Fatal(err)
		}
		sev := core.SeverityLow
		if i%5 == 0 {
			sev = core.SeverityHigh
		}
		if err := e.cat.SaveScan(ctx, cur.ID, core.ScanVerdict{VersionID: cur.ID, Digest: cur.Digest, Scanner: core.CombinedScanner,
			Status: core.VerdictPass, Summary: "integrity=pass", Findings: []core.Finding{{ID: "CVE-1", Severity: sev, Title: "x"}},
			FinishedAt: time.Now().Add(time.Second), KeyID: "k", SignedAt: time.Now(), Signature: make([]byte, 64)}); err != nil {
			e.t.Fatal(err)
		}
		job.Kind = core.JobEvaluate
		if err := e.p.HandleEvaluate(ctx, job); err != nil {
			e.t.Fatal(err)
		}
		switch st := e.state(cur); st {
		case core.StateApproved:
			if i%5 == 0 {
				e.t.Fatalf("item %d with a high finding approved", i)
			}
			auto++
		case core.StateNeedsReview:
			review++
		default:
			e.t.Fatalf("item %d: %s", i, st)
		}
	}
	return r, auto, review
}

func TestSeedIntoProd(t *testing.T) {
	e := setup(t)
	seeder := core.Principal{Subject: "oidc:sam", Kind: core.PrincipalUser, Groups: []string{"yardlock-seeders"}}

	t.Run("gate configured", func(t *testing.T) {
		e.withPolicy(standardPolicy(t, true))
		r, auto, review := e.seedLockfile(seeder, 50)
		if auto != 40 || review != 10 {
			t.Fatalf("auto %d review %d, want 40 and 10", auto, review)
		}
		got, err := e.cat.GetRequest(ctx, r.ID)
		if err != nil {
			t.Fatal(err)
		}
		if len(got.Requester.Groups) != 1 || got.Requester.Groups[0] != "yardlock-seeders" {
			t.Fatalf("stored requester groups %v", got.Requester.Groups)
		}
		var pending core.ID
		for _, it := range got.Items {
			if it.Status == core.ItemPending {
				pending = it.ID
			}
		}
		_, err = e.cat.Decide(ctx, core.DecideInput{RequestID: r.ID, ItemIDs: []core.ID{pending}, Kind: core.DecisionApprove,
			Decider: seeder, Feeds: []string{"prod"}, Reason: "mine"})
		if !errors.Is(err, core.ErrSelfApproval) {
			t.Fatalf("seeder approving own review item: %v", err)
		}
	})

	t.Run("seeder outside the group", func(t *testing.T) {
		e.withPolicy(standardPolicy(t, true))
		if _, auto, review := e.seedLockfile(core.Principal{Subject: "oidc:dev", Groups: []string{"dev"}}, 10); auto != 0 || review != 10 {
			t.Fatalf("auto %d review %d", auto, review)
		}
	})

	t.Run("no gate", func(t *testing.T) {
		e.withPolicy(standardPolicy(t, false))
		if _, auto, review := e.seedLockfile(seeder, 50); auto != 0 || review != 50 {
			t.Fatalf("auto %d review %d", auto, review)
		}
	})
}
