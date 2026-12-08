package policy

import (
	"crypto/ed25519"
	"slices"
	"testing"

	"github.com/BlackWebWolf/yardlock/internal/core"
	"github.com/BlackWebWolf/yardlock/internal/scan"
)

// Unsigned, foreign-key, replayed or re-bound verdicts must never let auto-approve through (ADR 0006).
func TestUntrustedVerdictsNeverAutoApprove(t *testing.T) {
	rs, errs := Compile([]byte(`
rules:
  - {id: yolo, action: auto-approve}
default: {action: auto-approve}
`))
	if errs != nil {
		t.Fatal(errs)
	}
	_, trustedKey, _ := ed25519.GenerateKey(nil)
	_, otherKey, _ := ed25519.GenerateKey(nil)
	pub := trustedKey.Public().(ed25519.PublicKey)
	verify := func(v core.ScanVerdict) bool {
		return v.KeyID == scan.KeyID(pub) && scan.VerifyVerdict(pub, v) == nil
	}
	eng := NewEngine(rs, Options{VerifyScan: verify})

	const pinned = core.Digest("sha256:1111111111111111111111111111111111111111111111111111111111111111")
	version := core.Version{ID: 7, Ref: core.PackageRef{Format: core.FormatNPM, Name: "a"}, Name: "1.0.0",
		State: core.StateQuarantined, Digest: pinned}
	sign := func(key ed25519.PrivateKey, id core.ID, d core.Digest) core.ScanVerdict {
		v, err := scan.SignVerdict(key, id, d, core.ScanVerdict{Scanner: "combined", Status: core.VerdictPass, StartedAt: now, FinishedAt: now}, now)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	tampered := sign(trustedKey, 7, pinned)
	tampered.Summary = "edited in the database"

	cases := []struct {
		name string
		scan core.ScanVerdict
		want core.OutcomeKind
	}{
		{"signed and bound", sign(trustedKey, 7, pinned), core.OutcomeAutoApprove},
		{"unsigned pass", core.ScanVerdict{VersionID: 7, Digest: pinned, Scanner: "combined", Status: core.VerdictPass}, core.OutcomeNeedsReview},
		{"untrusted key", sign(otherKey, 7, pinned), core.OutcomeNeedsReview},
		{"other version", sign(trustedKey, 8, pinned), core.OutcomeNeedsReview},
		{"other digest", sign(trustedKey, 7, "sha256:2222222222222222222222222222222222222222222222222222222222222222"), core.OutcomeNeedsReview},
		{"tampered after signing", tampered, core.OutcomeNeedsReview},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			out, err := eng.Evaluate(t.Context(), core.PolicyInput{Version: version, Feed: feeds["prod"], Now: now,
				Scans: []core.ScanVerdict{c.scan}})
			if err != nil {
				t.Fatal(err)
			}
			if out.Kind != c.want {
				t.Fatalf("got %s %v, want %s", out.Kind, out.RuleIDs, c.want)
			}
			if c.want != core.OutcomeAutoApprove && !slices.Contains(out.RuleIDs, InvariantScanError) {
				t.Fatalf("rules %v lack %s", out.RuleIDs, InvariantScanError)
			}
		})
	}

	t.Run("unpinned version cannot be bound", func(t *testing.T) {
		v := version
		v.Digest = ""
		out, err := eng.Evaluate(t.Context(), core.PolicyInput{Version: v, Feed: feeds["prod"], Now: now,
			Scans: []core.ScanVerdict{sign(trustedKey, 7, "")}})
		if err != nil {
			t.Fatal(err)
		}
		if out.Kind == core.OutcomeAutoApprove {
			t.Fatal("auto-approved a version without a pinned digest")
		}
	})

	t.Run("rules see untrusted verdicts as error", func(t *testing.T) {
		rs, errs := Compile([]byte(`
rules:
  - {id: clean-only, action: auto-approve, when: {scan: {status: [pass]}}}
default: {action: review}
`))
		if errs != nil {
			t.Fatal(errs)
		}
		e := NewEngine(rs, Options{VerifyScan: verify})
		out, err := e.Evaluate(t.Context(), core.PolicyInput{Version: version, Feed: feeds["prod"], Now: now,
			Scans: []core.ScanVerdict{{VersionID: 7, Digest: pinned, Scanner: "combined", Status: core.VerdictPass}}})
		if err != nil {
			t.Fatal(err)
		}
		if out.Kind != core.OutcomeNeedsReview || slices.Contains(out.RuleIDs, "clean-only") {
			t.Fatalf("got %s %v", out.Kind, out.RuleIDs)
		}
	})
}
