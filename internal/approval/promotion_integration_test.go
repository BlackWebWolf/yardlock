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

	"github.com/BlackWebWolf/yardlock/internal/catalog"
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

// A promotion review is filed by the system, but whoever asked for the version upstream (or promoted it
// there) is still its requester: they cannot decide it, and another approver can.
func TestPromotionReviewRefusesOriginRequesters(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	p := e.promotions()
	dave := core.Principal{Subject: "oidc:dave", Kind: core.PrincipalUser}
	erin := core.Principal{Subject: "oidc:erin", Kind: core.PrincipalUser}
	decide := func(req core.Request, by core.Principal) error {
		_, err := e.cat.Decide(ctx, core.DecideInput{RequestID: req.ID, Kind: core.DecisionApprove, Decider: by, Reason: "ok"})
		return err
	}
	queued := func(req core.Request, who core.Principal) bool {
		q, _, err := e.cat.ApprovalQueue(ctx, catalog.QueueQuery{Feeds: req.Feeds, ExcludeRequester: who.Subject})
		must(t, err)
		return slices.ContainsFunc(q, func(x catalog.QueueEntry) bool { return x.Request.ID == req.ID })
	}

	t.Run("auto promotion through staging to prod", func(t *testing.T) {
		v := e.approvedInSandbox(30*24*time.Hour, nil, core.VerdictWarn, "trusted")
		res, err := p.Promote(ctx, promotion(v.Version, core.SystemPrincipal, "staging", "sandbox"))
		must(t, err)
		staging := res.Pending
		if staging == nil || staging.Requester.Subject != core.SystemPrincipal.Subject ||
			!slices.Equal(staging.OriginRequesters, []string{requester.Subject}) {
			t.Fatalf("staging review %+v", res)
		}
		if err := decide(*staging, requester); !errors.Is(err, core.ErrSelfApproval) {
			t.Fatalf("requester approved the staging review: %v", err)
		}
		must(t, decide(*staging, dave))

		res, err = p.Promote(ctx, promotion(v.Version, core.SystemPrincipal, "prod", "staging"))
		must(t, err)
		prod := res.Pending
		if prod == nil || !slices.Equal(prod.OriginRequesters, []string{requester.Subject}) {
			t.Fatalf("prod review %+v", res)
		}
		if queued(*prod, requester) || !queued(*prod, erin) {
			t.Fatal("prod review queued for the origin requester, or not for another approver")
		}
		if err := decide(*prod, requester); !errors.Is(err, core.ErrSelfApproval) {
			t.Fatalf("requester approved the prod review: %v", err)
		}
		_, err = e.cat.RecordDecision(ctx, core.Decision{RequestItemID: prod.Items[0].ID, VersionID: v.ID,
			Kind: core.DecisionApprove, Decider: requester, Feeds: []string{"prod"}, Reason: "mine"})
		if !errors.Is(err, core.ErrSelfApproval) {
			t.Fatalf("requester recorded a prod decision: %v", err)
		}
		if e.activeIn(v.Version, "prod") {
			t.Fatal("refused decision approved prod")
		}
		must(t, decide(*prod, erin))
		if !e.activeIn(v.Version, "prod") {
			t.Fatal("other approver's decision did not approve prod")
		}
	})

	t.Run("manual promoter and an existing review", func(t *testing.T) {
		v := e.approvedInSandbox(2*24*time.Hour, nil, core.VerdictPass, "trusted")
		_, err := e.cat.Promote(ctx, promotion(v.Version, dave, "staging", "sandbox"))
		must(t, err)
		old, err := e.cat.CreateRequest(ctx, core.Request{Requester: core.SystemPrincipal, Feeds: []string{"prod"}, Reason: "filed earlier",
			Items: []core.RequestItem{{VersionID: v.ID}}})
		must(t, err)
		res, err := p.Promote(ctx, promotion(v.Version, core.SystemPrincipal, "prod", "staging"))
		must(t, err)
		want := []string{requester.Subject, dave.Subject}
		if res.Pending == nil || res.Pending.ID != old.ID || !slices.Equal(res.Pending.OriginRequesters, want) {
			t.Fatalf("prod review %+v, want request %d with origins %v", res.Pending, old.ID, want)
		}
		for _, by := range []core.Principal{requester, dave} {
			if err := decide(*res.Pending, by); !errors.Is(err, core.ErrSelfApproval) {
				t.Fatalf("%s approved the prod review: %v", by.Subject, err)
			}
		}
		must(t, decide(*res.Pending, erin))
	})
}

// A version a person rejected in any feed is never promoted by policy alone; a review is filed instead.
func TestPromotionAfterHumanRejection(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	v := e.approvedInSandbox(30*24*time.Hour, nil, core.VerdictPass, "trusted")
	req, err := e.cat.CreateRequest(ctx, core.Request{Requester: requester, Feeds: []string{"staging"}, Reason: "next",
		Items: []core.RequestItem{{VersionID: v.ID}}})
	must(t, err)
	_, err = e.cat.Decide(ctx, core.DecideInput{RequestID: req.ID, Kind: core.DecisionReject, Decider: approver, Reason: "not in staging"})
	must(t, err)

	res, err := e.promotions().Promote(ctx, promotion(v.Version, approver, "staging", "sandbox"))
	must(t, err)
	if res.Decision != nil || e.activeIn(v.Version, "staging") || res.Pending == nil ||
		!slices.Contains(res.Pending.Items[0].Outcome.RuleIDs, policy.InvariantHumanRejected) {
		t.Fatalf("promotion of a human-rejected version: %+v", res)
	}
}
