package policy

import (
	"crypto/ed25519"
	"slices"
	"strings"
	"testing"

	"github.com/BlackWebWolf/yardlock/internal/check"
	"github.com/BlackWebWolf/yardlock/internal/check/builtin"
	"github.com/BlackWebWolf/yardlock/internal/core"
	"github.com/BlackWebWolf/yardlock/internal/scan"
)

const kindPolicy = `
required_scanners:
  oci: [integrity, vulnerability, eol]
  npm: [integrity, {vulnerability: {min: 2}}, malware]
  terraform: [integrity]
  raw: [integrity]
  go: [integrity]
  terraform-module: [integrity]
  helm: [integrity]
feeds:
  prod: {eol: fail}
rules:
  - {id: open, action: auto-approve, when: {scan: {status: [pass]}}}
default: {action: review}
`

func TestKindRequirements(t *testing.T) {
	rs, errs := CompileFile([]byte(kindPolicy))
	if errs != nil {
		t.Fatal(errs)
	}
	_, key, _ := ed25519.GenerateKey(nil)
	pub := key.Public().(ed25519.PublicKey)
	eng := NewEngine(rs, Options{VerifyScan: func(v core.ScanVerdict) bool { return scan.VerifyVerdict(pub, v) == nil }})
	const pinned = core.Digest("sha256:2222222222222222222222222222222222222222222222222222222222222222")
	version := func(f core.Format) core.Version {
		return core.Version{ID: 9, Ref: core.PackageRef{Format: f, Name: "docker.io/library/node"}, Name: string(pinned),
			State: core.StateQuarantined, Digest: pinned}
	}
	eval := func(f core.Format, feed string, st core.VerdictStatus, summary string, fs ...core.Finding) core.Outcome {
		t.Helper()
		v, err := scan.SignVerdict(key, 9, pinned, core.ScanVerdict{Scanner: core.CombinedScanner, Status: st,
			Summary: summary, Findings: fs, StartedAt: now, FinishedAt: now}, now)
		if err != nil {
			t.Fatal(err)
		}
		o, err := eng.Evaluate(t.Context(), core.PolicyInput{Version: version(f), Feed: feeds[feed], Scans: []core.ScanVerdict{v}, Now: now})
		if err != nil {
			t.Fatal(err)
		}
		return o
	}
	reasons := func(o core.Outcome) string { return strings.Join(o.Reasons, "\n") }

	t.Run("satisfied by trivy only", func(t *testing.T) {
		o := eval(core.FormatOCI, "sandbox", core.VerdictPass, "eol=pass, integrity=pass, trivy=pass")
		if o.Kind != core.OutcomeAutoApprove {
			t.Fatalf("got %s %v", o.Kind, o.Reasons)
		}
		if want := "required: integrity (by integrity), vulnerability (by trivy), eol (by eol)"; !strings.Contains(reasons(o), want) {
			t.Fatalf("reasons %q lack %q", reasons(o), want)
		}
	})
	t.Run("satisfied by grype only", func(t *testing.T) {
		o := eval(core.FormatOCI, "sandbox", core.VerdictPass, "eol=pass, grype=pass, integrity=pass")
		if o.Kind != core.OutcomeAutoApprove || !strings.Contains(reasons(o), "vulnerability (by grype)") {
			t.Fatalf("got %s %v", o.Kind, o.Reasons)
		}
	})
	t.Run("missing kind goes to review", func(t *testing.T) {
		o := eval(core.FormatOCI, "sandbox", core.VerdictPass, "eol=pass, integrity=pass")
		if o.Kind != core.OutcomeNeedsReview || !slices.Contains(o.RuleIDs, RuleRequiredMissing) ||
			!strings.Contains(reasons(o), "missing: vulnerability; no vulnerability scan") {
			t.Fatalf("got %s %v %q", o.Kind, o.RuleIDs, reasons(o))
		}
		if got := core.RequiredMissing(eng, core.FormatOCI, []string{"sandbox"}, nil); !slices.Equal(got, []string{"integrity", "vulnerability", "eol"}) {
			t.Fatalf("RequiredMissing = %v", got)
		}
	})
	t.Run("noop never satisfies", func(t *testing.T) {
		o := eval(core.FormatOCI, "sandbox", core.VerdictPass, "eol=pass, integrity=pass, noop=pass")
		if o.Kind != core.OutcomeNeedsReview || !strings.Contains(reasons(o), "missing: vulnerability") {
			t.Fatalf("got %s %q", o.Kind, reasons(o))
		}
	})
	t.Run("min 2 needs two vulnerability checks", func(t *testing.T) {
		o := eval(core.FormatNPM, "sandbox", core.VerdictPass, "integrity=pass, npm-heuristics=pass, osv=pass")
		if o.Kind != core.OutcomeNeedsReview || !strings.Contains(reasons(o), "missing: vulnerability (min 2)") {
			t.Fatalf("got %s %q", o.Kind, reasons(o))
		}
		o = eval(core.FormatNPM, "sandbox", core.VerdictPass, "grype=pass, integrity=pass, npm-heuristics=pass, osv=pass")
		if o.Kind != core.OutcomeAutoApprove || !strings.Contains(reasons(o), "vulnerability (min 2) (by grype, osv)") {
			t.Fatalf("got %s %q", o.Kind, reasons(o))
		}
	})
	t.Run("eol check without trivy rejects in prod", func(t *testing.T) {
		eolOS := core.Finding{ID: "eol.os", Severity: core.SeverityHigh, Title: "alpine 3.17 is end of life (end of life 2024-11-22)",
			Location: "docker.io/library/node"}
		o := eval(core.FormatOCI, "prod", core.VerdictWarn, "eol=warn, grype=pass, integrity=pass", eolOS)
		if o.Kind != core.OutcomeReject || !slices.Contains(o.RuleIDs, RuleEOL) {
			t.Fatalf("got %s %v", o.Kind, o.RuleIDs)
		}
	})
	t.Run("unknown check name in a verdict counts for nothing", func(t *testing.T) {
		o := eval(core.FormatOCI, "sandbox", core.VerdictPass, "eol=pass, integrity=pass, acme=pass")
		if o.Kind != core.OutcomeNeedsReview {
			t.Fatalf("got %s", o.Kind)
		}
	})
}

func TestKindRequirementValidation(t *testing.T) {
	base := "rules: []\ndefault: {action: review}\n"
	doc := func(oci string) string {
		return "required_scanners: {oci: " + oci + ", npm: [integrity], terraform: [integrity], raw: [integrity], go: [integrity], terraform-module: [integrity], helm: [integrity]}\n" + base
	}
	cases := []struct{ name, oci, want string }{
		{"kind without provider for format", "[malware]", "0 check(s) of kind malware scan oci"},
		{"min above providers", "[{vulnerability: {min: 3}}]", "2 check(s) of kind vulnerability scan oci, 3 required"},
		{"min on a name", "[{trivy: {min: 2}}]", `"trivy" is not a check kind`},
		{"min zero", "[{vulnerability: {min: 0}}]", "min must be at least 1"},
		{"duplicate kind", "[vulnerability, vulnerability]", `duplicate "vulnerability"`},
		{"unknown kind", "[licence]", `unknown check or kind "licence"`},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, errs := CompileFile([]byte(doc(c.oci)))
			if !slices.ContainsFunc(errs, func(e error) bool { return strings.Contains(e.Error(), c.want) }) {
				t.Fatalf("errors %v lack %q", errs, c.want)
			}
		})
	}
	for _, ok := range []string{"[integrity, vulnerability, eol]", "[integrity, trivy, grype]", "[{vulnerability: {min: 2}}]"} {
		if _, errs := CompileFile([]byte(doc(ok))); errs != nil {
			t.Errorf("%s: %v", ok, errs)
		}
	}
}

// A policy may name a check that exists only in the registry it is loaded with (external checks).
func TestPolicyValidatesAgainstGivenRegistry(t *testing.T) {
	ext := check.Descriptor{Name: "acme-scan", Kinds: []check.Kind{check.KindLicense}, Formats: []core.Format{core.FormatOCI},
		New: func(check.Deps) (core.Scanner, error) { return nil, nil }}
	reg, err := builtin.Registry().With(ext)
	if err != nil {
		t.Fatal(err)
	}
	doc := "required_scanners: {oci: [integrity, acme-scan, license], npm: [integrity], terraform: [integrity], raw: [integrity], go: [integrity], terraform-module: [integrity], helm: [integrity]}\n" +
		"rules: []\ndefault: {action: review}\n"
	if _, errs := CompileFile([]byte(doc)); len(errs) == 0 {
		t.Fatal("built-in registry accepted an external check")
	}
	rs, errs := CompileFileWith([]byte(doc), reg, nil)
	if errs != nil {
		t.Fatal(errs)
	}
	ran := map[string]core.VerdictStatus{"integrity": core.VerdictPass, "acme-scan": core.VerdictPass}
	if got := NewEngine(rs, Options{}).UnmetRequirements(core.FormatOCI, "", ran); len(got) != 0 {
		t.Fatalf("unmet %v", got)
	}
}
