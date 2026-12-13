package core

import (
	"context"
	"regexp"
	"slices"
	"strings"
	"time"
)

// FeedChangedChannel is the Postgres NOTIFY channel written in the same transaction as every change to
// what a feed serves (approval, promotion, revoke, expiry, blob promotion completing). The payload is
// JSON {"version_id":N,"package_id":N}. Adapters that cache metadata must invalidate on it.
const FeedChangedChannel = "yardlock_feed_changed"

// DecideInput decides request items in one transaction. Items must belong to the request; empty = all pending items.
type DecideInput struct {
	RequestID ID
	ItemIDs   []ID
	Kind      DecisionKind // approve or reject
	Decider   Principal
	Feeds     []string // approve scope, subset of the request's feeds; empty = all of them
	ExpiresAt *time.Time
	Reason    string
	At        time.Time
	// OverrideScans lets a person approve a version that has no scan verdicts (ErrScansMissing otherwise).
	OverrideScans bool
}

type ItemDecision struct {
	Decision Decision
	Item     RequestItem
	Version  Version // state after the decision
}

type DecideResult struct {
	Request Request // after the decision
	Items   []ItemDecision
}

type RevokeInput struct {
	VersionID ID
	Actor     Principal
	Reason    string
	At        time.Time
}

type RevokeResult struct {
	Decision Decision
	Version  Version
}

// ApprovalFlow is the atomic form of decide and revoke: decision, state transition, feed approvals,
// item status, audit events and the follow-up promote job commit together or not at all.
// Racing deciders on one item: exactly one wins, the others get ErrConflict.
type ApprovalFlow interface {
	Decide(ctx context.Context, in DecideInput) (DecideResult, error)
	// Revoke moves an approved version to revoked and closes all its feed approvals; callers fire
	// the revocation notification from the result.
	Revoke(ctx context.Context, in RevokeInput) (RevokeResult, error)
}

// AutoDecider is the policy-driven form of Decide: a quarantined version passes through needs_review
// inside the same transaction as the decision, so nothing is left half-approved. Decider must be
// SystemPrincipal; an item that is already decided yields ErrConflict.
type AutoDecider interface {
	AutoDecide(ctx context.Context, in DecideInput) (DecideResult, error)
}

// LatestVerdicts keeps the newest run of every scanner.
func LatestVerdicts(scans []ScanVerdict) []ScanVerdict {
	var out []ScanVerdict
	for i := len(scans) - 1; i >= 0; i-- {
		if !slices.ContainsFunc(out, func(x ScanVerdict) bool { return x.Scanner == scans[i].Scanner }) {
			out = append(out, scans[i])
		}
	}
	return out
}

// VerdictReuseWindow is how long verdicts stand for a new request of a version that already has them: a
// rejected version requested again within it is decided on them without a rescan. Past it the scanner
// databases have moved on.
const VerdictReuseWindow = 24 * time.Hour

// CurrentVerdicts keeps the newest run of every scanner that describes the version's current request: finished
// after it was last requested, or reusable from just before (VerdictReuseWindow). A version last requested before
// RequestedAt was recorded keeps every newest run.
func CurrentVerdicts(scans []ScanVerdict, v Version) []ScanVerdict {
	if v.RequestedAt == nil {
		return LatestVerdicts(scans)
	}
	since := v.RequestedAt.Add(-VerdictReuseWindow)
	return slices.DeleteFunc(LatestVerdicts(scans), func(s ScanVerdict) bool { return s.FinishedAt.Before(since) })
}

// HumanRejection is the latest decision a person (any non-system principal) took on the version when it is a
// reject; nil when nobody did or the latest one approves or promotes. ds must be in decision order.
func HumanRejection(ds []Decision) *Decision {
	for i := len(ds) - 1; i >= 0; i-- {
		d := ds[i]
		if d.Decider.Kind == PrincipalSystem {
			continue
		}
		switch d.Kind {
		case DecisionReject:
			return &d
		case DecisionApprove, DecisionPromotion:
			return nil
		}
	}
	return nil
}

// FreshVerdicts keeps the newest run of every scanner that finished after the version entered its
// current state; older runs no longer describe it.
func FreshVerdicts(scans []ScanVerdict, v Version) []ScanVerdict {
	return slices.DeleteFunc(LatestVerdicts(scans), func(s ScanVerdict) bool { return s.FinishedAt.Before(v.StateChangedAt) })
}

// TrustedVerdicts downgrades verdicts that are unsigned, badly signed, or bound to another digest to error
// (ADR 0006); a nil verify trusts none.
func TrustedVerdicts(scans []ScanVerdict, v Version, verify func(ScanVerdict) bool) []ScanVerdict {
	out := make([]ScanVerdict, len(scans))
	for i, s := range scans {
		out[i] = s
		switch {
		case verify == nil || !verify(s):
			out[i].Status, out[i].Summary = VerdictError, "verdict signature not verified"
		case s.Digest != v.Digest || s.VersionID != v.ID:
			out[i].Status, out[i].Summary = VerdictError, "verdict is bound to another digest"
		}
	}
	return out
}

// AutoApproveAllowed re-asserts the policy guarantee (ADR 0006, F10): only an all-pass set of verdicts auto-approves.
func AutoApproveAllowed(verdicts []ScanVerdict) bool {
	return len(verdicts) > 0 && !slices.ContainsFunc(verdicts, func(s ScanVerdict) bool { return s.Status != VerdictPass })
}

// CombinedScanner names the verdict the scan worker signs over all applicable scanners; its signed Summary
// lists every scanner that ran as "name=status, ...".
const CombinedScanner = "combined"

var scannerPart = regexp.MustCompile(`^([a-z0-9][a-z0-9-]*)=(pass|warn|fail|error)$`)

func statusRank(s VerdictStatus) int {
	switch s {
	case VerdictPass:
		return 0
	case VerdictWarn:
		return 1
	case VerdictFail:
		return 3
	}
	return 2
}

// ScannerStatuses expands verdicts into one status per scanner that ran. A combined verdict whose summary does not
// parse, or whose status is not the worst of its parts (it was rewritten as untrusted), counts as "combined=error".
func ScannerStatuses(verdicts []ScanVerdict) map[string]VerdictStatus {
	out := map[string]VerdictStatus{}
	set := func(n string, s VerdictStatus) {
		if old, ok := out[n]; !ok || statusRank(s) > statusRank(old) {
			out[n] = s
		}
	}
	for _, v := range verdicts {
		if v.Scanner != CombinedScanner {
			set(v.Scanner, v.Status)
			continue
		}
		parts := map[string]VerdictStatus{}
		worst, ok := VerdictPass, v.Summary != ""
		for p := range strings.SplitSeq(v.Summary, ", ") {
			m := scannerPart.FindStringSubmatch(p)
			if m == nil {
				ok = false
				break
			}
			parts[m[1]] = VerdictStatus(m[2])
			if statusRank(VerdictStatus(m[2])) > statusRank(worst) {
				worst = VerdictStatus(m[2])
			}
		}
		if !ok || worst != v.Status {
			set(CombinedScanner, VerdictError)
			continue
		}
		for n, s := range parts {
			set(n, s)
		}
	}
	return out
}

// RuleRequiredMissing is the outcome rule id when a required scanner has no verdict (F11).
const RuleRequiredMissing = "scan.required-missing"

// RuleScanTimeout marks an item sent to review because no scan had finished; late results re-run policy for it.
const RuleScanTimeout = "pipeline.scan-timeout"

// ScanRequirements is implemented by policy engines that require checks (by name or kind) per format and feed (F11).
type ScanRequirements interface {
	// UnmetRequirements describes each requirement for f in feed that the checks in ran do not satisfy.
	UnmetRequirements(f Format, feed string, ran map[string]VerdictStatus) []string
}

// RequiredMissing lists the requirements pol declares for format f in any of feeds that no verdict satisfies;
// nil when pol declares no requirements. Auto-approval needs this empty (F11).
func RequiredMissing(pol PolicyEngine, f Format, feeds []string, verdicts []ScanVerdict) []string {
	r, ok := pol.(ScanRequirements)
	if !ok {
		return nil
	}
	ran := ScannerStatuses(verdicts)
	var missing []string
	for _, feed := range feeds {
		for _, s := range r.UnmetRequirements(f, feed, ran) {
			if !slices.Contains(missing, s) {
				missing = append(missing, s)
			}
		}
	}
	return missing
}
