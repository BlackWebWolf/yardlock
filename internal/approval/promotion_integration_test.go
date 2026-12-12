//go:build integration

package approval

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/BlackWebWolf/yardlock/internal/core"
	"github.com/BlackWebWolf/yardlock/internal/policy"
)

const promotionPolicy = `
rules:
  - {id: clean, when: {scan: {status: [pass]}}, action: auto-approve}
default: {action: review}
`

type pversion struct {
	core.Version
	requestID core.ID
}

// approvedInSandbox approves a version published age ago into sandbox through a request capped at capAt
// and waits for the promote job to copy its blobs.
func (e *env) approvedInSandbox(age time.Duration, capAt *time.Time, verdict core.VerdictStatus, keyID string) pversion {
	e.t.Helper()
	v := e.approveInSandbox(age, capAt, verdict, keyID)
	e.eventually("blobs promoted", func() bool {
		cur, err := e.cat.GetVersionByID(context.Background(), v.ID)
		return err == nil && cur.State == core.StateApproved && !cur.BlobsPending
	})
	cur, err := e.cat.GetVersionByID(context.Background(), v.ID)
	must(e.t, err)
	return pversion{Version: cur, requestID: v.requestID}
}

// approveInSandbox is approvedInSandbox without waiting for the promote job.
func (e *env) approveInSandbox(age time.Duration, capAt *time.Time, verdict core.VerdictStatus, keyID string) pversion {
	e.t.Helper()
	ctx := context.Background()
	e.n++
	ref := core.PackageRef{Format: core.FormatNPM, Name: fmt.Sprintf("promo%d", e.n)}
	_, err := e.cat.UpsertPackage(ctx, ref, "https://registry.npmjs.org")
	must(e.t, err)
	pub := time.Now().UTC().Add(-age)
	v, err := e.cat.DiscoverVersion(ctx, core.Version{Ref: ref, Name: "1.0.0", UpstreamPublishedAt: &pub})
	must(e.t, err)
	data := []byte(fmt.Sprintf("promo tarball %d", e.n))
	sum := sha256.Sum256(data)
	d := core.Digest("sha256:" + hex.EncodeToString(sum[:]))
	_, err = e.blobs.Put(ctx, d, bytes.NewReader(data))
	must(e.t, err)
	must(e.t, e.cat.PinFile(ctx, v.ID, core.VersionFile{Path: "pkg.tgz", Digest: d, Size: int64(len(data))}))
	for _, to := range []core.VersionState{core.StateRequested, core.StateQuarantined, core.StateNeedsReview} {
		v, err = e.cat.Transition(ctx, core.TransitionInput{VersionID: v.ID, From: v.State, To: to, Actor: core.SystemPrincipal})
		must(e.t, err)
	}
	must(e.t, e.cat.SaveScan(ctx, v.ID, core.ScanVerdict{VersionID: v.ID, Digest: d, Scanner: "osv", Status: verdict,
		StartedAt: time.Now(), FinishedAt: time.Now(), KeyID: keyID, SignedAt: time.Now(), Signature: make([]byte, 64)}))
	req, err := e.cat.CreateRequest(ctx, core.Request{Requester: requester, Feeds: []string{"sandbox"}, Reason: "try",
		ExpiresAt: capAt, Items: []core.RequestItem{{VersionID: v.ID}}})
	must(e.t, err)
	res, err := e.cat.Decide(ctx, core.DecideInput{RequestID: req.ID, Kind: core.DecisionApprove, Decider: approver, Reason: "ok"})
	must(e.t, err)
	return pversion{Version: res.Items[0].Version, requestID: req.ID}
}

func (e *env) promotions() *Promotions {
	rs, errs := policy.Compile([]byte(promotionPolicy))
	if errs != nil {
		e.t.Fatal(errs)
	}
	return &Promotions{Store: e.cat, Policy: policy.NewEngine(rs, policy.Options{}),
		VerifyScan: func(v core.ScanVerdict) bool { return v.KeyID == "trusted" }}
}

func promotion(v core.Version, by core.Principal, to, from string) core.Decision {
	return core.Decision{VersionID: v.ID, Kind: core.DecisionPromotion, Decider: by, Feeds: []string{to}, SourceFeed: from, Reason: "soaked"}
}

func (e *env) activeIn(v core.Version, feed string) bool {
	e.t.Helper()
	aps, err := e.cat.FeedApprovals(context.Background(), v.ID)
	must(e.t, err)
	return slices.ContainsFunc(aps, func(a core.FeedApproval) bool { return a.FeedName == feed && a.Active() })
}

func TestPromotionGate(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	p := e.promotions()

	t.Run("stricter release-age gate in the target makes a pending item, not an approval", func(t *testing.T) {
		v := e.approvedInSandbox(2*24*time.Hour, nil, core.VerdictPass, "trusted")
		res, err := p.Promote(ctx, promotion(v.Version, approver, "staging", "sandbox"))
		must(t, err)
		if res.Decision != nil || res.Pending == nil || e.activeIn(v.Version, "staging") {
			t.Fatalf("promoted past the 7d gate: %+v", res)
		}
		req := res.Pending
		it := req.Items[0]
		if req.Status != core.RequestReview || !slices.Equal(req.Feeds, []string{"staging"}) || req.Requester.Subject != approver.Subject ||
			it.VersionID != v.ID || it.Status != core.ItemPending || it.Outcome == nil || it.Outcome.Kind != core.OutcomeNeedsReview ||
			!slices.Contains(it.Outcome.RuleIDs, RuleReleaseAge) {
			t.Fatalf("pending request %+v item %+v outcome %+v", req, it, it.Outcome)
		}
		again, err := p.Promote(ctx, promotion(v.Version, approver, "staging", "sandbox"))
		must(t, err)
		if again.Pending == nil || again.Pending.ID != req.ID {
			t.Fatalf("second promotion filed another request: %+v", again)
		}

		_, err = e.cat.Decide(ctx, core.DecideInput{RequestID: req.ID, Kind: core.DecisionReject, Decider: core.Principal{Subject: "oidc:dave"}, Reason: "too young"})
		must(t, err)
		cur, err := e.cat.GetVersionByID(ctx, v.ID)
		must(t, err)
		if cur.State != core.StateApproved || !e.activeIn(v.Version, "sandbox") || e.activeIn(v.Version, "staging") {
			t.Fatalf("rejecting the promotion item changed the version: %s", cur.State)
		}
		auto, err := p.Promote(ctx, promotion(v.Version, core.SystemPrincipal, "staging", "sandbox"))
		must(t, err)
		if auto.Pending == nil || auto.Pending.ID != req.ID {
			t.Fatalf("auto promotion re-filed a rejected promotion: %+v", auto)
		}
	})

	t.Run("old and clean promotes with the request cap", func(t *testing.T) {
		capAt := time.Now().UTC().Add(48 * time.Hour).Truncate(time.Microsecond)
		v := e.approvedInSandbox(30*24*time.Hour, &capAt, core.VerdictPass, "trusted")
		res, err := p.Promote(ctx, promotion(v.Version, approver, "staging", "sandbox"))
		must(t, err)
		if res.Decision == nil || res.Decision.Kind != core.DecisionPromotion || !e.activeIn(v.Version, "staging") {
			t.Fatalf("not promoted: %+v", res)
		}
		cur, err := e.cat.GetVersionByID(ctx, v.ID)
		must(t, err)
		if cur.ExpiresAt == nil || !cur.ExpiresAt.Equal(capAt) {
			t.Fatalf("expiry %v, want the request cap %v", cur.ExpiresAt, capAt)
		}
		if _, err := p.Promote(ctx, promotion(v.Version, approver, "staging", "sandbox")); !errors.Is(err, core.ErrAlreadyExists) {
			t.Fatalf("repeat promotion: %v", err)
		}
	})

	t.Run("uncapped promotion takes the target default", func(t *testing.T) {
		v := e.approvedInSandbox(30*24*time.Hour, nil, core.VerdictPass, "trusted")
		res, err := p.Promote(ctx, promotion(v.Version, approver, "staging", "sandbox"))
		must(t, err)
		cur, err := e.cat.GetVersionByID(ctx, v.ID)
		must(t, err)
		want := res.Decision.DecidedAt.Add(365 * 24 * time.Hour)
		if cur.ExpiresAt == nil || cur.ExpiresAt.Sub(want).Abs() > time.Second {
			t.Fatalf("expiry %v, want %v", cur.ExpiresAt, want)
		}
	})

	t.Run("unsigned verdict and warn go to review", func(t *testing.T) {
		for _, c := range []struct {
			status core.VerdictStatus
			key    string
			rule   string
		}{
			{core.VerdictPass, "unknown", "default"},
			{core.VerdictWarn, "trusted", "default"},
			{core.VerdictFail, "trusted", policy.InvariantScanFail},
		} {
			v := e.approvedInSandbox(30*24*time.Hour, nil, c.status, c.key)
			res, err := p.Promote(ctx, promotion(v.Version, approver, "staging", "sandbox"))
			must(t, err)
			if res.Pending == nil || e.activeIn(v.Version, "staging") || !slices.Contains(res.Pending.Items[0].Outcome.RuleIDs, c.rule) {
				t.Fatalf("%s/%s: %+v", c.status, c.key, res)
			}
		}
	})

	t.Run("refusals leave no pending request", func(t *testing.T) {
		v := e.approvedInSandbox(2*24*time.Hour, nil, core.VerdictPass, "trusted")
		if _, err := p.Promote(ctx, promotion(v.Version, approver, "prod", "staging")); !errors.Is(err, core.ErrNotApproved) {
			t.Fatalf("no source approval: %v", err)
		}
		if _, found, err := e.cat.LatestFeedItem(ctx, v.ID, "prod"); err != nil || found {
			t.Fatalf("pending request filed for a refused promotion: %v %v", found, err)
		}
	})

	t.Run("gated catalog reports pending as not approved", func(t *testing.T) {
		v := e.approvedInSandbox(2*24*time.Hour, nil, core.VerdictPass, "trusted")
		_, err := GatedCatalog{Catalog: e.cat, Promotions: p}.Promote(ctx, promotion(v.Version, core.SystemPrincipal, "staging", "sandbox"))
		if !errors.Is(err, core.ErrNotApproved) || !errors.Is(err, ErrPending) {
			t.Fatalf("err = %v", err)
		}
	})
}

// An approver promoting right after the source approval, while the promote job is still copying blobs
// (slow for an OCI index), must not get 409 not_approved; serving still waits for the copy.
func TestPromotionWhileBlobsPending(t *testing.T) {
	e := setup(t)
	e.blobs.gate = make(chan struct{})
	ctx := context.Background()
	v := e.approveInSandbox(30*24*time.Hour, nil, core.VerdictPass, "trusted")
	if v.State != core.StateApproved || !v.BlobsPending {
		t.Fatalf("version after approval: %+v", v.Version)
	}
	res, err := e.promotions().Promote(ctx, promotion(v.Version, approver, "staging", "sandbox"))
	must(t, err)
	if res.Decision == nil || !e.activeIn(v.Version, "staging") {
		t.Fatalf("not promoted into staging: %+v", res)
	}
	_, err = e.cat.Promote(ctx, promotion(v.Version, approver, "prod", "staging"))
	must(t, err)
	f := fixture{digest: v.Digest}
	for _, feed := range []string{"sandbox", "staging", "prod"} {
		if e.servable(feed, f) {
			t.Fatalf("served in %s before the blobs were copied", feed)
		}
	}
	close(e.blobs.gate)
	e.eventually("servable in prod", func() bool { return e.servable("prod", f) })
	if !e.servable("sandbox", f) || !e.servable("staging", f) {
		t.Fatal("servable in every promoted feed expected")
	}
}
