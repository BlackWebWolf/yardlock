package policy

import (
	"crypto/ed25519"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/BlackWebWolf/yardlock/internal/core"
	"github.com/BlackWebWolf/yardlock/internal/scan"
)

const requiredPolicy = `
required_scanners:
  oci: [integrity, trivy]
  npm: [integrity, osv, npm-heuristics]
  terraform: [integrity]
  raw: [integrity]
  go: [integrity]
  terraform-module: [integrity]
  helm: [integrity]
feeds:
  prod: {eol: fail}
  staging:
    required_scanners: {raw: [integrity]}
rules:
  - {id: open, action: auto-approve, when: {scan: {status: [pass]}}}
default: {action: review}
`

func TestRequiredScanners(t *testing.T) {
	rs, errs := CompileFile([]byte(requiredPolicy))
	if errs != nil {
		t.Fatal(errs)
	}
	_, key, _ := ed25519.GenerateKey(nil)
	pub := key.Public().(ed25519.PublicKey)
	eng := NewEngine(rs, Options{VerifyScan: func(v core.ScanVerdict) bool { return scan.VerifyVerdict(pub, v) == nil }})

	const pinned = core.Digest("sha256:1111111111111111111111111111111111111111111111111111111111111111")
	oci := core.Version{ID: 7, Ref: core.PackageRef{Format: core.FormatOCI, Name: "docker.io/library/node"}, Name: string(pinned),
		State: core.StateQuarantined, Digest: pinned}
	combined := func(st core.VerdictStatus, summary string, fs ...core.Finding) core.ScanVerdict {
		v, err := scan.SignVerdict(key, oci.ID, pinned, core.ScanVerdict{Scanner: core.CombinedScanner, Status: st,
			Summary: summary, Findings: fs, StartedAt: now, FinishedAt: now}, now)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	eval := func(feed string, scans ...core.ScanVerdict) core.Outcome {
		t.Helper()
		o, err := eng.Evaluate(t.Context(), core.PolicyInput{Version: oci, Feed: feeds[feed], Scans: scans, Now: now})
		if err != nil {
			t.Fatal(err)
		}
		return o
	}
	eosl := core.Finding{ID: "eol.os", Severity: core.SeverityHigh, Title: "debian 10.13 is end of life"}

	t.Run("integrity only goes to review", func(t *testing.T) {
		o := eval("sandbox", combined(core.VerdictPass, "integrity=pass"))
		if o.Kind != core.OutcomeNeedsReview || !slices.Contains(o.RuleIDs, RuleRequiredMissing) {
			t.Fatalf("got %s %v", o.Kind, o.RuleIDs)
		}
		r := strings.Join(o.Reasons, "\n")
		for _, want := range []string{"checked: integrity=pass; required: integrity (by integrity), trivy; missing: trivy; no vulnerability scan",
			"required scanners missing: trivy"} {
			if !strings.Contains(r, want) {
				t.Fatalf("reasons %q lack %q", r, want)
			}
		}
	})
	t.Run("all required pass auto-approves", func(t *testing.T) {
		o := eval("sandbox", combined(core.VerdictPass, "integrity=pass, trivy=pass"))
		if o.Kind != core.OutcomeAutoApprove || o.ExpiresAt == nil {
			t.Fatalf("got %s %v %v", o.Kind, o.RuleIDs, o.Reasons)
		}
	})
	t.Run("noop never satisfies", func(t *testing.T) {
		o := eval("sandbox", combined(core.VerdictPass, "noop=pass, integrity=pass"))
		if o.Kind != core.OutcomeNeedsReview || !slices.Contains(o.RuleIDs, RuleRequiredMissing) {
			t.Fatalf("got %s %v", o.Kind, o.RuleIDs)
		}
	})
	t.Run("unsigned all-pass counts as missing", func(t *testing.T) {
		v := combined(core.VerdictPass, "integrity=pass, trivy=pass")
		v.Signature = nil
		o := eval("sandbox", v)
		if o.Kind != core.OutcomeNeedsReview || !strings.Contains(strings.Join(o.Reasons, "\n"), "missing: integrity, trivy") {
			t.Fatalf("got %s %v %v", o.Kind, o.RuleIDs, o.Reasons)
		}
	})
	t.Run("EOSL warns in sandbox", func(t *testing.T) {
		o := eval("sandbox", combined(core.VerdictWarn, "integrity=pass, trivy=warn", eosl))
		if o.Kind != core.OutcomeNeedsReview || slices.Contains(o.RuleIDs, RuleEOL) {
			t.Fatalf("got %s %v", o.Kind, o.RuleIDs)
		}
	})
	t.Run("EOSL rejected in prod", func(t *testing.T) {
		o := eval("prod", combined(core.VerdictWarn, "integrity=pass, trivy=warn", eosl))
		if o.Kind != core.OutcomeReject || !slices.Contains(o.RuleIDs, RuleEOL) {
			t.Fatalf("got %s %v", o.Kind, o.RuleIDs)
		}
	})
	t.Run("untrusted EOSL does not reject", func(t *testing.T) {
		v := combined(core.VerdictWarn, "integrity=pass, trivy=warn", eosl)
		v.Signature = nil
		if o := eval("prod", v); o.Kind == core.OutcomeReject {
			t.Fatalf("got %s %v", o.Kind, o.RuleIDs)
		}
	})
	t.Run("feed override", func(t *testing.T) {
		if got := fmt.Sprint(eng.Requirements(core.FormatRaw, "staging")); got != "[integrity]" {
			t.Fatal(got)
		}
		if got := fmt.Sprint(eng.Requirements(core.FormatOCI, "staging")); got != "[integrity trivy]" {
			t.Fatal(got)
		}
	})
}

// A policy written for 0.1.1 (no go, terraform-module or helm entries) still loads when only the 0.1 formats are
// enabled; enabling a new format without its entry is refused by name, and a version of a format without an entry
// never auto-approves.
func TestRequiredScannersEnabledFormats(t *testing.T) {
	old, err := os.ReadFile(filepath.Join("testdata", "standard-v0.1.1.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	v01 := []core.Format{core.FormatTerraform, core.FormatNPM, core.FormatOCI, core.FormatRaw}
	if _, errs := CompileFileWith(old, nil, v01); errs != nil {
		t.Fatalf("0.1.1 policy with the 0.1 formats: %v", errs)
	}
	for _, f := range []core.Format{core.FormatGo, core.FormatTerraformModule, core.FormatHelm} {
		_, errs := CompileFileWith(old, nil, append(slices.Clone(v01), f))
		want := fmt.Sprintf("required_scanners.%s: format %s is enabled but has no entry", f, f)
		if len(errs) != 1 || !strings.Contains(errs[0].Error(), want) || !strings.Contains(errs[0].Error(), "  "+string(f)+": [integrity") {
			t.Fatalf("%s enabled: %v", f, errs)
		}
	}
	if _, errs := CompileFile(old); len(errs) != 3 {
		t.Fatalf("every format enabled: %v", errs)
	}

	doc := "required_scanners: {oci: [integrity], npm: [integrity], terraform: [integrity], raw: [integrity]}\n" +
		"rules:\n  - {id: open, action: auto-approve}\ndefault: {action: review}\n"
	rs, errs := CompileFileWith([]byte(doc), nil, v01)
	if errs != nil {
		t.Fatal(errs)
	}
	eng := NewEngine(rs, Options{})
	in := core.PolicyInput{Version: core.Version{ID: 1, Ref: core.PackageRef{Format: core.FormatGo, Name: "golang.org/x/text"},
		Name: "v0.14.0", State: core.StateQuarantined}, Feed: feeds["sandbox"], Now: now,
		Scans: []core.ScanVerdict{{Scanner: core.CombinedScanner, Status: core.VerdictPass, Summary: "integrity=pass", StartedAt: now, FinishedAt: now}}}
	o, err := eng.Evaluate(t.Context(), in)
	if err != nil {
		t.Fatal(err)
	}
	if o.Kind != core.OutcomeNeedsReview || !slices.Contains(o.RuleIDs, RuleRequiredMissing) ||
		!strings.Contains(strings.Join(o.Reasons, "\n"), "required_scanners.go (no entry)") {
		t.Fatalf("go without an entry: %s %v %v", o.Kind, o.RuleIDs, o.Reasons)
	}
	if got := eng.UnmetRequirements(core.FormatGo, "sandbox", nil); !slices.Equal(got, []string{"required_scanners.go (no entry)"}) {
		t.Fatalf("unmet = %v", got)
	}
	// Compile (not a deployed file) keeps its meaning: no entry, no requirement.
	loose, errs := Compile([]byte(doc))
	if errs != nil {
		t.Fatal(errs)
	}
	if o, _ := NewEngine(loose, Options{}).Evaluate(t.Context(), in); o.Kind != core.OutcomeAutoApprove {
		t.Fatalf("loose: %s %v", o.Kind, o.Reasons)
	}
}

func TestRequiredScannersValidation(t *testing.T) {
	base := "rules: []\ndefault: {action: review}\n"
	full := func(oci string) string {
		return fmt.Sprintf("required_scanners: {oci: %s, npm: [integrity], terraform: [integrity], raw: [integrity], go: [integrity], terraform-module: [integrity], helm: [integrity]}\n", oci) + base
	}
	cases := []struct{ name, doc, want string }{
		{"unknown scanner", full("[integrity, clamav]"), `unknown check or kind "clamav"`},
		{"noop", full("[noop]"), "noop never satisfies"},
		{"not applicable", full("[osv]"), `check "osv" does not scan oci`},
		{"empty list", full("[]"), "empty list"},
		{"format missing", "required_scanners: {npm: [integrity]}\n" + base, "required_scanners.oci"},
		{"section missing", base, "required_scanners.terraform"},
		{"bad eol", full("[integrity]") + "feeds: {prod: {eol: maybe}}\n", "feeds.prod.eol"},
		{"unknown format", full("[integrity]") + "feeds: {prod: {required_scanners: {pypi: [integrity]}}}\n", `unknown format "pypi"`},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, errs := CompileFile([]byte(c.doc))
			if !slices.ContainsFunc(errs, func(e error) bool { return strings.Contains(e.Error(), c.want) }) {
				t.Fatalf("errors %v lack %q", errs, c.want)
			}
		})
	}
	if _, errs := CompileFile([]byte(full("[integrity, trivy]"))); errs != nil {
		t.Fatal(errs)
	}
}

func TestScannerStatuses(t *testing.T) {
	cases := []struct {
		name string
		v    core.ScanVerdict
		want map[string]core.VerdictStatus
	}{
		{"parts", core.ScanVerdict{Scanner: "combined", Status: core.VerdictWarn, Summary: "integrity=pass, trivy=warn"},
			map[string]core.VerdictStatus{"integrity": core.VerdictPass, "trivy": core.VerdictWarn}},
		{"status disagrees with parts", core.ScanVerdict{Scanner: "combined", Status: core.VerdictError, Summary: "integrity=pass"},
			map[string]core.VerdictStatus{"combined": core.VerdictError}},
		{"rewritten summary", core.ScanVerdict{Scanner: "combined", Status: core.VerdictError, Summary: "untrusted verdict: integrity=pass"},
			map[string]core.VerdictStatus{"combined": core.VerdictError}},
		{"no applicable scanners", core.ScanVerdict{Scanner: "combined", Status: core.VerdictError, Summary: "no applicable scanners"},
			map[string]core.VerdictStatus{"combined": core.VerdictError}},
		{"single scanner", core.ScanVerdict{Scanner: "osv", Status: core.VerdictPass}, map[string]core.VerdictStatus{"osv": core.VerdictPass}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := core.ScannerStatuses([]core.ScanVerdict{c.v})
			if fmt.Sprint(got) != fmt.Sprint(c.want) {
				t.Fatalf("got %v, want %v", got, c.want)
			}
		})
	}
}
