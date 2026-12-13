package policy

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/BlackWebWolf/yardlock/internal/core"
)

var now = time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)

func ago(d time.Duration) *time.Time { t := now.Add(-d); return &t }

const day = 24 * time.Hour

var feeds = map[string]core.Feed{
	"sandbox": {Name: "sandbox", DefaultApprovalTTL: 30 * day},
	"staging": {Name: "staging", MinReleaseAge: 7 * day, DefaultApprovalTTL: 365 * day},
	"prod":    {Name: "prod", MinReleaseAge: 7 * day, DefaultApprovalTTL: 365 * day},
}

func pass(scanner string) core.ScanVerdict {
	return core.ScanVerdict{Scanner: scanner, Status: core.VerdictPass}
}

func withSev(scanner string, st core.VerdictStatus, s core.Severity) core.ScanVerdict {
	return core.ScanVerdict{Scanner: scanner, Status: st, Findings: []core.Finding{{ID: "X", Severity: s}}}
}

type tc struct {
	name     string
	feed     string
	format   core.Format
	pkg      string
	version  string
	state    core.VersionState
	age      time.Duration
	noAge    bool
	scans    []core.ScanVerdict
	approved []string
	want     core.OutcomeKind
	rule     string
	// bare skips adding passing verdicts for the required scanners the case does not mention.
	bare bool
}

// withRequired adds a pass for every required scanner the scans do not mention, so cases test their rule.
func withRequired(e *Engine, f core.Format, feed string, scans []core.ScanVerdict) []core.ScanVerdict {
	if len(scans) == 0 {
		return scans
	}
	out := slices.Clone(scans)
	for _, q := range e.Requirements(f, feed) {
		ran := core.ScannerStatuses(out)
		if q.met(q.SatisfiedBy(e.Checks(), ran)) {
			continue
		}
		names := []string{q.Name}
		if q.Name == "" {
			names = e.Checks().Providers(q.Kind, f)[:q.Min]
		}
		for _, s := range names {
			if _, ok := ran[s]; !ok {
				out = append(out, pass(s))
			}
		}
	}
	return out
}

func run(t *testing.T, file string, cases []tc) {
	t.Helper()
	eng, err := Open(filepath.Join("..", "..", "examples", "policy", file), Options{
		Baseline: func(_ context.Context, _ core.Feed, _ core.PackageRef) ([]string, error) { return nil, nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			approved := c.approved
			eng.opts.Baseline = func(context.Context, core.Feed, core.PackageRef) ([]string, error) { return approved, nil }
			v := core.Version{Ref: core.PackageRef{Format: c.format, Name: c.pkg}, Name: c.version, State: c.state}
			if !c.noAge {
				v.UpstreamPublishedAt = ago(c.age)
			}
			scans := c.scans
			if !c.bare {
				scans = withRequired(eng, c.format, c.feed, scans)
			}
			out, err := eng.Evaluate(t.Context(), core.PolicyInput{Version: v, Feed: feeds[c.feed], Scans: scans, Now: now})
			if err != nil {
				t.Fatal(err)
			}
			if out.Kind != c.want || !slices.Contains(out.RuleIDs, c.rule) {
				t.Fatalf("got %s %v (%v), want %s via %s", out.Kind, out.RuleIDs, out.Reasons, c.want, c.rule)
			}
		})
	}
}

func TestTryPolicy(t *testing.T) {
	npm := func(c tc) tc { c.format, c.pkg = core.FormatNPM, "is-number"; return c }
	run(t, "try.yaml", []tc{
		npm(tc{name: "sandbox auto without a vulnerability check", feed: "sandbox", version: "7.0.0", age: 30 * day, bare: true,
			scans: []core.ScanVerdict{pass("integrity"), pass("npm-heuristics")}, want: core.OutcomeAutoApprove, rule: "sandbox-open"}),
		npm(tc{name: "prod new package goes to review", feed: "prod", version: "7.0.0", age: 30 * day,
			want: core.OutcomeNeedsReview, rule: "default"}),
	})
}

func TestStandardPolicy(t *testing.T) {
	npm := func(c tc) tc { c.format, c.pkg = core.FormatNPM, "lodash"; return c }
	run(t, "standard.yaml", []tc{
		npm(tc{name: "fail rejected", feed: "prod", version: "4.17.22", age: 30 * day, approved: []string{"4.17.21"},
			scans: []core.ScanVerdict{withSev("trivy", core.VerdictFail, core.SeverityCritical)}, want: core.OutcomeReject, rule: "reject-failed-scan"}),
		npm(tc{name: "sandbox auto no age gate", feed: "sandbox", version: "9.9.9", age: time.Hour,
			scans: []core.ScanVerdict{pass("trivy")}, want: core.OutcomeAutoApprove, rule: "sandbox-open"}),
		npm(tc{name: "sandbox high finding goes to default", feed: "sandbox", version: "9.9.9", age: time.Hour,
			scans: []core.ScanVerdict{withSev("trivy", core.VerdictWarn, core.SeverityHigh)}, want: core.OutcomeNeedsReview, rule: "default"}),
		npm(tc{name: "prod young held", feed: "prod", version: "4.17.22", age: 2 * day, approved: []string{"4.17.21"},
			scans: []core.ScanVerdict{pass("trivy")}, want: core.OutcomeHold, rule: "hold-young-release"}),
		npm(tc{name: "prod patch old clean", feed: "prod", version: "4.17.22", age: 8 * day, approved: []string{"4.17.21"},
			scans: []core.ScanVerdict{pass("trivy")}, want: core.OutcomeAutoApprove, rule: "patch-minor-clean"}),
		npm(tc{name: "staging minor with warn goes to review", feed: "staging", version: "4.18.0", age: 8 * day, approved: []string{"4.17.21"},
			scans: []core.ScanVerdict{withSev("osv", core.VerdictWarn, core.SeverityLow)}, want: core.OutcomeNeedsReview, rule: "default"}),
		npm(tc{name: "major goes to review", feed: "prod", version: "5.0.0", age: 30 * day, approved: []string{"4.17.21"},
			scans: []core.ScanVerdict{pass("trivy")}, want: core.OutcomeNeedsReview, rule: "default"}),
		npm(tc{name: "prerelease goes to review", feed: "prod", version: "4.17.22-rc.1", age: 30 * day, approved: []string{"4.17.21"},
			scans: []core.ScanVerdict{pass("trivy")}, want: core.OutcomeNeedsReview, rule: "default"}),
		npm(tc{name: "no scans never auto", feed: "prod", version: "4.17.22", age: 30 * day, approved: []string{"4.17.21"},
			want: core.OutcomeNeedsReview, rule: "default"}),
		npm(tc{name: "unknown publish date is not old", feed: "prod", version: "4.17.22", noAge: true, approved: []string{"4.17.21"},
			scans: []core.ScanVerdict{pass("trivy")}, want: core.OutcomeNeedsReview, rule: "default"}),
		npm(tc{name: "first version of package", feed: "prod", version: "1.0.0", age: 30 * day,
			scans: []core.ScanVerdict{pass("trivy")}, want: core.OutcomeNeedsReview, rule: "default"}),
		npm(tc{name: "revoked", feed: "sandbox", version: "1.0.0", state: core.StateRevoked, age: 30 * day,
			scans: []core.ScanVerdict{pass("trivy")}, want: core.OutcomeReject, rule: InvariantRevoked}),
	})
}

func TestStrictProdPolicy(t *testing.T) {
	ok := []core.ScanVerdict{pass("osv"), pass("trivy")}
	run(t, "strict-prod.yaml", []tc{
		{name: "high severity rejected", feed: "prod", format: core.FormatNPM, pkg: "x", version: "1.0.1", age: 60 * day,
			scans: []core.ScanVerdict{withSev("trivy", core.VerdictWarn, core.SeverityHigh)}, want: core.OutcomeReject, rule: "reject-high-severity"},
		{name: "young held", feed: "prod", format: core.FormatNPM, pkg: "x", version: "1.0.1", age: 10 * day,
			scans: ok, want: core.OutcomeHold, rule: "hold-young-release"},
		{name: "hashicorp minor", feed: "prod", format: core.FormatTerraform, pkg: "hashicorp/aws", version: "6.1.0", age: 20 * day,
			approved: []string{"6.0.0"}, scans: ok, want: core.OutcomeAutoApprove, rule: "hashicorp-providers"},
		{name: "hashicorp needs a scan", feed: "prod", format: core.FormatTerraform, pkg: "hashicorp/aws", version: "6.1.0", age: 20 * day,
			approved: []string{"6.0.0"}, want: core.OutcomeNeedsReview, rule: "default"},
		{name: "integrity-only oci goes to review", feed: "prod", format: core.FormatOCI, pkg: "docker.io/library/alpine", version: "3.20.2", age: 20 * day,
			approved: []string{"3.20.1"}, scans: []core.ScanVerdict{pass("integrity")}, bare: true, want: core.OutcomeNeedsReview, rule: RuleRequiredMissing},
		{name: "hashicorp major", feed: "prod", format: core.FormatTerraform, pkg: "hashicorp/aws", version: "7.0.0", age: 20 * day,
			approved: []string{"6.0.0"}, scans: ok, want: core.OutcomeNeedsReview, rule: "default"},
		{name: "third-party provider", feed: "prod", format: core.FormatTerraform, pkg: "evil/aws", version: "6.0.1", age: 20 * day,
			approved: []string{"6.0.0"}, scans: ok, want: core.OutcomeNeedsReview, rule: "default"},
		{name: "scoped npm patch", feed: "prod", format: core.FormatNPM, pkg: "@types/node", version: "22.1.1", age: 20 * day,
			approved: []string{"22.1.0"}, scans: ok, want: core.OutcomeAutoApprove, rule: "npm-scoped-patch"},
		{name: "scoped npm minor", feed: "prod", format: core.FormatNPM, pkg: "@types/node", version: "22.2.0", age: 20 * day,
			approved: []string{"22.1.0"}, scans: ok, want: core.OutcomeNeedsReview, rule: "default"},
		{name: "glob does not cross scope slash", feed: "prod", format: core.FormatNPM, pkg: "@types/node/deep", version: "22.1.1", age: 20 * day,
			approved: []string{"22.1.0"}, scans: ok, want: core.OutcomeNeedsReview, rule: "default"},
		{name: "oci non-semver tag is major", feed: "prod", format: core.FormatOCI, pkg: "docker.io/library/alpine", version: "sha256:abcd", age: 20 * day,
			approved: []string{"3.20.1"}, scans: ok, want: core.OutcomeNeedsReview, rule: "default"},
		{name: "oci patch", feed: "prod", format: core.FormatOCI, pkg: "docker.io/library/alpine", version: "3.20.2", age: 20 * day,
			approved: []string{"3.20.1"}, scans: ok, want: core.OutcomeAutoApprove, rule: "oci-library-patch"},
		{name: "raw review", feed: "prod", format: core.FormatRaw, pkg: "https://x/y", version: "1.0.0", age: 20 * day,
			scans: ok, want: core.OutcomeNeedsReview, rule: "raw-needs-human"},
	})
}

func TestScanGatedPolicy(t *testing.T) {
	run(t, "scan-gated.yaml", []tc{
		{name: "missing scans hold", feed: "prod", format: core.FormatNPM, pkg: "x", version: "1.0.0", age: day, want: core.OutcomeHold, rule: "wait-for-scan"},
		{name: "npm heuristics fail", feed: "prod", format: core.FormatNPM, pkg: "x", version: "1.0.0", age: day,
			scans: []core.ScanVerdict{{Scanner: "npm-heuristics", Status: core.VerdictFail}}, want: core.OutcomeReject, rule: "reject-npm-heuristics-fail"},
		{name: "sandbox auto", feed: "sandbox", format: core.FormatNPM, pkg: "x", version: "1.0.0", age: day,
			scans: []core.ScanVerdict{pass("trivy")}, want: core.OutcomeAutoApprove, rule: "sandbox-all"},
		{name: "sandbox scanner error blocked", feed: "sandbox", format: core.FormatNPM, pkg: "x", version: "1.0.0", age: day,
			scans: []core.ScanVerdict{pass("trivy"), {Scanner: "osv", Status: core.VerdictError}}, want: core.OutcomeNeedsReview, rule: InvariantScanError},
	})
}

func TestOutcomeDetails(t *testing.T) {
	eng, err := Open(filepath.Join("..", "..", "examples", "policy", "standard.yaml"), Options{
		Baseline: func(context.Context, core.Feed, core.PackageRef) ([]string, error) { return []string{"1.0.0"}, nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	in := core.PolicyInput{
		Version: core.Version{Ref: core.PackageRef{Format: core.FormatNPM, Name: "a"}, Name: "1.0.1", UpstreamPublishedAt: ago(2 * day)},
		Feed:    feeds["prod"], Now: now,
	}
	out, err := eng.Evaluate(t.Context(), in)
	if err != nil {
		t.Fatal(err)
	}
	if want := now.Add(5 * day); out.Kind != core.OutcomeHold || out.Until == nil || !out.Until.Equal(want) {
		t.Fatalf("hold until = %v, want %v (%v)", out.Until, want, out.Kind)
	}

	in.Version.UpstreamPublishedAt = ago(10 * day)
	in.Scans = withRequired(eng, core.FormatNPM, "prod", []core.ScanVerdict{pass("trivy")})
	out, _ = eng.Evaluate(t.Context(), in)
	if want := now.Add(365 * day); out.ExpiresAt == nil || !out.ExpiresAt.Equal(want) {
		t.Fatalf("expiry = %v, want feed default %v", out.ExpiresAt, want)
	}

	in.Feed = feeds["sandbox"]
	out, _ = eng.Evaluate(t.Context(), in)
	if want := now.Add(30 * day); out.ExpiresAt == nil || !out.ExpiresAt.Equal(want) {
		t.Fatalf("sandbox expiry = %v, want %v", out.ExpiresAt, want)
	}
}

func TestExpiresInOverride(t *testing.T) {
	rs, errs := Compile([]byte(`
rules:
  - {id: short, when: {package: [a]}, action: auto-approve, expires_in: 2w}
  - {id: forever, when: {package: [b]}, action: auto-approve, expires_in: never}
default: {action: review}
`))
	if errs != nil {
		t.Fatal(errs)
	}
	eng := NewEngine(rs, Options{})
	ev := func(name string) core.Outcome {
		o, err := eng.Evaluate(t.Context(), core.PolicyInput{
			Version: core.Version{Ref: core.PackageRef{Format: core.FormatNPM, Name: name}, Name: "1.0.0"},
			Feed:    feeds["prod"], Scans: []core.ScanVerdict{pass("t")}, Now: now,
		})
		if err != nil {
			t.Fatal(err)
		}
		return o
	}
	if o := ev("a"); o.ExpiresAt == nil || !o.ExpiresAt.Equal(now.Add(14*day)) {
		t.Fatalf("a: %v", o.ExpiresAt)
	}
	if o := ev("b"); o.Kind != core.OutcomeAutoApprove || o.ExpiresAt != nil {
		t.Fatalf("b: %+v", o)
	}
}

func TestScanFailRejectsUnderAnyRule(t *testing.T) {
	rs, errs := Compile([]byte(`
rules:
  - {id: wait, when: {package: [held]}, action: hold, hold_for: 1h}
default: {action: review}
`))
	if errs != nil {
		t.Fatal(errs)
	}
	eng := NewEngine(rs, Options{})
	for _, name := range []string{"held", "other"} {
		out, err := eng.Evaluate(t.Context(), core.PolicyInput{
			Version: core.Version{Ref: core.PackageRef{Format: core.FormatNPM, Name: name}, Name: "1.0.0"},
			Feed:    feeds["prod"], Now: now, Scans: []core.ScanVerdict{pass("a"), {Scanner: "b", Status: core.VerdictFail}},
		})
		if err != nil {
			t.Fatal(err)
		}
		if out.Kind != core.OutcomeReject || out.Until != nil || !slices.Contains(out.RuleIDs, InvariantScanFail) {
			t.Fatalf("%s: got %+v", name, out)
		}
	}
}

func TestInvariantsOverEveryAutoApproveRule(t *testing.T) {
	rs, errs := Compile([]byte(`
rules:
  - {id: yolo, action: auto-approve}
default: {action: auto-approve}
`))
	if errs != nil {
		t.Fatal(errs)
	}
	eng := NewEngine(rs, Options{})
	base := core.PolicyInput{
		Version: core.Version{Ref: core.PackageRef{Format: core.FormatNPM, Name: "a"}, Name: "1.0.0"},
		Feed:    feeds["prod"], Now: now,
	}
	cases := []struct {
		name  string
		state core.VersionState
		scans []core.ScanVerdict
		want  core.OutcomeKind
		id    string
	}{
		{"fail among passes", core.StateQuarantined, []core.ScanVerdict{pass("a"), {Scanner: "b", Status: core.VerdictFail}}, core.OutcomeReject, InvariantScanFail},
		{"warn", core.StateQuarantined, []core.ScanVerdict{pass("a"), {Scanner: "b", Status: core.VerdictWarn}}, core.OutcomeNeedsReview, InvariantScanWarn},
		{"missing", core.StateQuarantined, nil, core.OutcomeNeedsReview, InvariantScanMissing},
		{"error", core.StateQuarantined, []core.ScanVerdict{{Scanner: "a", Status: core.VerdictError}}, core.OutcomeNeedsReview, InvariantScanError},
		{"error and warn", core.StateQuarantined, []core.ScanVerdict{{Scanner: "a", Status: core.VerdictWarn}, {Scanner: "b", Status: core.VerdictError}}, core.OutcomeNeedsReview, InvariantScanError},
		{"revoked", core.StateRevoked, []core.ScanVerdict{pass("a")}, core.OutcomeReject, InvariantRevoked},
		{"clean", core.StateQuarantined, []core.ScanVerdict{pass("a")}, core.OutcomeAutoApprove, "yolo"},
		{"human rejected", core.StateQuarantined, []core.ScanVerdict{pass("a")}, core.OutcomeNeedsReview, InvariantHumanRejected},
		{"human rejected and fail", core.StateQuarantined, []core.ScanVerdict{{Scanner: "a", Status: core.VerdictFail}}, core.OutcomeReject, InvariantScanFail},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			in := base
			in.Version.State, in.Scans = c.state, c.scans
			if strings.HasPrefix(c.name, "human rejected") {
				in.HumanRejection = &core.Decision{Kind: core.DecisionReject, Decider: core.Principal{Subject: "oidc:bob", Kind: core.PrincipalUser},
					Reason: "typosquat", DecidedAt: now}
			}
			out, err := eng.Evaluate(t.Context(), in)
			if err != nil {
				t.Fatal(err)
			}
			if out.Kind != c.want || !slices.Contains(out.RuleIDs, c.id) {
				t.Fatalf("got %s %v", out.Kind, out.RuleIDs)
			}
			if out.Kind != core.OutcomeAutoApprove && out.ExpiresAt != nil {
				t.Fatal("downgraded outcome kept ExpiresAt")
			}
		})
	}
}

func TestClassifyBump(t *testing.T) {
	cases := []struct {
		target   string
		approved []string
		want     bumpKind
	}{
		{"1.2.4", []string{"1.2.3"}, bumpPatch},
		{"v1.2.4", []string{"1.2.3"}, bumpPatch},
		{"1.3.0", []string{"1.2.3"}, bumpMinor},
		{"2.0.0", []string{"1.2.3"}, bumpMajor},
		{"1.2.4", nil, bumpNew},
		{"1.2.4", []string{"1.2.3", "1.1.0", "2.0.0"}, bumpPatch},
		{"1.2.5", []string{"1.2.3", "2.0.0"}, bumpPatch},
		{"1.2.3", []string{"1.2.3"}, bumpMajor},
		{"1.2.2", []string{"1.2.3"}, bumpMajor},
		{"1.2.4-rc.1", []string{"1.2.3"}, bumpPatch},
		{"1.2.3", []string{"1.2.3-rc.1"}, bumpPatch},
		{"1.2.3-rc.2", []string{"1.2.3-rc.1"}, bumpPatch},
		{"1.2.3-rc.2", []string{"1.2.3-rc.10"}, bumpMajor},
		{"1.2.3-beta", []string{"1.2.3-alpha"}, bumpPatch},
		{"1.2.3-1", []string{"1.2.3-alpha"}, bumpMajor},
		{"0.2.0", []string{"0.1.9"}, bumpMinor},
		{"latest", []string{"1.0.0"}, bumpMajor},
		{"3.20", []string{"3.19"}, bumpMajor},
		{"sha256:abcd", []string{"1.0.0"}, bumpMajor},
		{"1.0.1", []string{"weekly-2026"}, bumpMajor},
		{"1.0.1+build5", []string{"1.0.0"}, bumpPatch},
		{"01.0.1", []string{"1.0.0"}, bumpMajor},
	}
	for _, c := range cases {
		if got := classifyBump(c.target, c.approved); got != c.want {
			t.Errorf("classifyBump(%q, %v) = %s, want %s", c.target, c.approved, got, c.want)
		}
	}
}

func TestPrereleaseMatcher(t *testing.T) {
	rs, errs := Compile([]byte(`
rules:
  - {id: pre, when: {prerelease: true}, action: reject}
default: {action: review}
`))
	if errs != nil {
		t.Fatal(errs)
	}
	eng := NewEngine(rs, Options{})
	for v, want := range map[string]core.OutcomeKind{"1.0.0-rc.1": core.OutcomeReject, "1.0.0": core.OutcomeNeedsReview, "latest": core.OutcomeNeedsReview} {
		out, _ := eng.Evaluate(t.Context(), core.PolicyInput{Version: core.Version{Name: v}, Feed: feeds["prod"], Now: now})
		if out.Kind != want {
			t.Errorf("%s: %s", v, out.Kind)
		}
	}
}

func TestBumpWithoutBaselineFailsClosed(t *testing.T) {
	rs, errs := Compile([]byte("rules:\n  - {id: p, when: {bump: [patch]}, action: auto-approve}\ndefault: {action: review}\n"))
	if errs != nil {
		t.Fatal(errs)
	}
	if _, err := NewEngine(rs, Options{}).Evaluate(t.Context(), core.PolicyInput{Now: now}); err == nil {
		t.Fatal("want error without baseline source")
	}
}

func TestApprovedInInputIsBaseline(t *testing.T) {
	rs, errs := Compile([]byte("rules:\n  - {id: p, when: {bump: [patch]}, action: auto-approve}\ndefault: {action: review}\n"))
	if errs != nil {
		t.Fatal(errs)
	}
	fallbackCalled := false
	eng := NewEngine(rs, Options{Baseline: func(context.Context, core.Feed, core.PackageRef) ([]string, error) {
		fallbackCalled = true
		return []string{"2.0.0"}, nil
	}})
	in := core.PolicyInput{
		Version: core.Version{Ref: core.PackageRef{Format: core.FormatNPM, Name: "a"}, Name: "1.0.1"},
		Feed:    feeds["prod"], Scans: []core.ScanVerdict{pass("t")}, Now: now,
		Approved: map[string][]core.Version{"prod": {{Name: "1.0.0"}}, "staging": {{Name: "0.1.0"}}},
	}
	out, err := eng.Evaluate(t.Context(), in)
	if err != nil || out.Kind != core.OutcomeAutoApprove || fallbackCalled {
		t.Fatalf("out=%+v err=%v fallback=%v", out, err, fallbackCalled)
	}

	in.Approved = map[string][]core.Version{"prod": nil}
	if out, _ := eng.Evaluate(t.Context(), in); out.Kind != core.OutcomeNeedsReview || fallbackCalled {
		t.Fatalf("empty approved set: %+v fallback=%v", out, fallbackCalled)
	}

	in.Approved = map[string][]core.Version{"staging": {{Name: "1.0.0"}}}
	if _, err := eng.Evaluate(t.Context(), in); err != nil || !fallbackCalled {
		t.Fatalf("feed missing from Approved must use Options.Baseline: err=%v fallback=%v", err, fallbackCalled)
	}

	if _, err := NewEngine(rs, Options{}).Evaluate(t.Context(), core.PolicyInput{Feed: feeds["prod"], Now: now,
		Approved: map[string][]core.Version{"prod": {{Name: "1.0.0"}}}}); err != nil {
		t.Fatalf("Approved alone must satisfy bump rules: %v", err)
	}
}

func TestStrictDecoding(t *testing.T) {
	cases := map[string]string{
		"unknown top-level":   "rules: []\ndefault: {action: review}\nextra: 1\n",
		"unknown rule field":  "rules:\n  - {id: a, action: review, colour: red}\ndefault: {action: review}\n",
		"unknown when field":  "rules:\n  - {id: a, action: review, when: {frmat: [npm]}}\ndefault: {action: review}\n",
		"no default":          "rules:\n  - {id: a, action: review}\n",
		"bad action":          "rules:\n  - {id: a, action: allow}\ndefault: {action: review}\n",
		"missing id":          "rules:\n  - {action: review}\ndefault: {action: review}\n",
		"duplicate id":        "rules:\n  - {id: a, action: review}\n  - {id: a, action: review}\ndefault: {action: review}\n",
		"reserved id":         "rules:\n  - {id: default, action: review}\ndefault: {action: review}\n",
		"bad format":          "rules:\n  - {id: a, action: review, when: {format: [pypi]}}\ndefault: {action: review}\n",
		"bad bump":            "rules:\n  - {id: a, action: review, when: {bump: [huge]}}\ndefault: {action: review}\n",
		"bad duration":        "rules:\n  - {id: a, action: auto-approve, expires_in: soon}\ndefault: {action: review}\n",
		"expires on review":   "rules:\n  - {id: a, action: review, expires_in: 1d}\ndefault: {action: review}\n",
		"hold without time":   "rules:\n  - {id: a, action: hold}\ndefault: {action: review}\n",
		"bad severity":        "rules:\n  - {id: a, action: review, when: {scan: {max_severity: {min: dire}}}}\ndefault: {action: review}\n",
		"inverted severity":   "rules:\n  - {id: a, action: review, when: {scan: {max_severity: {min: high, max: low}}}}\ndefault: {action: review}\n",
		"bad status":          "rules:\n  - {id: a, action: review, when: {scan: {status: [ok]}}}\ndefault: {action: review}\n",
		"missing plus status": "rules:\n  - {id: a, action: review, when: {scan: {missing: true, status: [pass]}}}\ndefault: {action: review}\n",
		"default with when":   "rules: []\ndefault: {action: review, when: {feed: [prod]}}\n",
		"empty file":          "",
		"not yaml":            "rules: [\n",
	}
	for name, src := range cases {
		t.Run(name, func(t *testing.T) {
			rs, errs := Compile([]byte(src))
			if len(errs) == 0 || rs != nil {
				t.Fatalf("accepted %q", src)
			}
		})
	}
}

func TestValidateReportsAllErrors(t *testing.T) {
	p := filepath.Join(t.TempDir(), "p.yaml")
	if err := os.WriteFile(p, []byte("rules:\n  - {id: a, action: nope}\n  - {id: b, action: alsonope}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	errs := Validate(p)
	if len(errs) < 3 {
		t.Fatalf("want >=3 errors (2 actions + default), got %v", errs)
	}
	if errs := Validate(filepath.Join(t.TempDir(), "missing.yaml")); len(errs) != 1 {
		t.Fatalf("missing file: %v", errs)
	}
	for _, f := range []string{"standard", "strict-prod", "scan-gated"} {
		if errs := Validate(filepath.Join("..", "..", "examples", "policy", f+".yaml")); errs != nil {
			t.Errorf("%s: %v", f, errs)
		}
	}
}

func TestExamplesDirAllValid(t *testing.T) {
	files, _ := filepath.Glob(filepath.Join("..", "..", "examples", "policy", "*.yaml"))
	if len(files) == 0 {
		t.Fatal("no examples")
	}
	for _, f := range files {
		if errs := Validate(f); errs != nil {
			t.Errorf("%s: %v", f, errs)
		}
	}
}

const requiredAll = "required_scanners: {oci: [integrity], npm: [integrity], terraform: [integrity], raw: [integrity], go: [integrity], terraform-module: [integrity], helm: [integrity]}\n"
const policyA = requiredAll + "rules:\n  - {id: a, action: auto-approve}\ndefault: {action: review}\n"
const policyB = requiredAll + "rules:\n  - {id: b, action: reject}\ndefault: {action: review}\n"

func evalOne(t *testing.T, e *Engine) core.Outcome {
	t.Helper()
	o, err := e.Evaluate(t.Context(), core.PolicyInput{
		Version: core.Version{Ref: core.PackageRef{Format: core.FormatNPM}, Name: "1.0.0"}, Feed: feeds["sandbox"], Scans: []core.ScanVerdict{pass("integrity")}, Now: now,
	})
	if err != nil {
		t.Fatal(err)
	}
	return o
}

// writeAtomic replaces p by rename, like a ConfigMap symlink swap, so Run never sees a half-written file.
func writeAtomic(t *testing.T, p, s string) {
	t.Helper()
	tmp := p + ".tmp"
	if err := os.WriteFile(tmp, []byte(s), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(tmp, p); err != nil {
		t.Fatal(err)
	}
}

func TestHotReloadSwapAndBrokenFileKeepsRules(t *testing.T) {
	p := filepath.Join(t.TempDir(), "p.yaml")
	writeAtomic(t, p, policyA)
	var reloads, failures atomic.Int32
	e, err := Open(p, Options{PollInterval: 10 * time.Millisecond, OnReload: func(err error) {
		reloads.Add(1)
		if err != nil {
			failures.Add(1)
		}
	}})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	go func() { _ = e.Run(ctx) }()

	if id := evalOne(t, e).RuleIDs[0]; id != "a" {
		t.Fatalf("initial rule %s", id)
	}
	writeAtomic(t, p, policyB)
	waitFor(t, func() bool { return evalOne(t, e).RuleIDs[0] == "b" })
	if failures.Load() != 0 {
		t.Fatalf("%d failed reloads before the broken file", failures.Load())
	}

	writeAtomic(t, p, "rules: [oops\n")
	waitFor(t, func() bool { return failures.Load() == 1 })
	if id := evalOne(t, e).RuleIDs[0]; id != "b" {
		t.Fatalf("broken file replaced rules: %s", id)
	}
	n := reloads.Load()
	time.Sleep(60 * time.Millisecond)
	if reloads.Load() != n {
		t.Fatal("unchanged broken file is retried every tick")
	}

	writeAtomic(t, p, policyA)
	waitFor(t, func() bool { return evalOne(t, e).RuleIDs[0] == "a" })
}

// An in-place write can be read half done, and a truncated policy may still compile: a change is loaded only once
// two polls read the same bytes.
func TestPollLoadsOnlyStableContent(t *testing.T) {
	p := filepath.Join(t.TempDir(), "p.yaml")
	write := func(s string) {
		t.Helper()
		if err := os.WriteFile(p, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(policyA)
	var errs []error
	e, err := Open(p, Options{OnReload: func(err error) { errs = append(errs, err) }})
	if err != nil {
		t.Fatal(err)
	}
	if e.poll(nil) != nil {
		t.Fatal("unchanged file is pending")
	}

	truncated := requiredAll + "rules: []\ndefault: {action: auto-approve}\n"
	if _, cerr := CompileFile([]byte(truncated)); cerr != nil {
		t.Fatalf("the half-written policy must compile for this test: %v", cerr)
	}
	write(truncated)
	pending := e.poll(nil)
	write(policyB)
	pending = e.poll(pending)
	if pending == nil || evalOne(t, e).RuleIDs[0] != "a" || len(errs) != 1 {
		t.Fatalf("half-written file loaded: rule %v, reloads %d", evalOne(t, e).RuleIDs, len(errs))
	}
	if pending = e.poll(pending); pending != nil || evalOne(t, e).RuleIDs[0] != "b" || len(errs) != 2 || errs[1] != nil {
		t.Fatalf("stable file not loaded: rule %v, reloads %v", evalOne(t, e).RuleIDs, errs)
	}

	write("")
	pending = e.poll(nil)
	write("rules: [oops\n")
	if pending = e.poll(e.poll(pending)); pending != nil || len(errs) != 3 || errs[2] == nil ||
		strings.Contains(errs[2].Error(), "empty policy file") || evalOne(t, e).RuleIDs[0] != "b" {
		t.Fatalf("broken file: rule %v, reloads %v", evalOne(t, e).RuleIDs, errs)
	}
	if e.poll(e.poll(nil)) != nil || len(errs) != 3 {
		t.Fatalf("unchanged broken file retried: %v", errs)
	}

	if err := os.Remove(p); err != nil {
		t.Fatal(err)
	}
	if e.poll(nil) != nil || len(errs) != 4 || errs[3] == nil || evalOne(t, e).RuleIDs[0] != "b" {
		t.Fatalf("deleted file: rule %v, reloads %v", evalOne(t, e).RuleIDs, errs)
	}
}

func TestBrokenInitialFileFails(t *testing.T) {
	p := filepath.Join(t.TempDir(), "p.yaml")
	if err := os.WriteFile(p, []byte("nope: 1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(p, Options{}); err == nil || !strings.Contains(err.Error(), p) {
		t.Fatalf("err = %v", err)
	}
	if _, err := Open(filepath.Join(t.TempDir(), "absent"), Options{}); err == nil {
		t.Fatal("missing file accepted")
	}
}

func TestReloadKeepsOldRulesOnDeletedFile(t *testing.T) {
	p := filepath.Join(t.TempDir(), "p.yaml")
	if err := os.WriteFile(p, []byte(policyA), 0o600); err != nil {
		t.Fatal(err)
	}
	e, err := Open(p, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(p); err != nil {
		t.Fatal(err)
	}
	if err := e.Reload(); err == nil {
		t.Fatal("want error")
	}
	if evalOne(t, e).RuleIDs[0] != "a" {
		t.Fatal("rules lost")
	}
}

func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("condition not met in time")
}

func TestHumanRejectionReason(t *testing.T) {
	rs, errs := Compile([]byte("rules: []\ndefault: {action: auto-approve}\n"))
	if errs != nil {
		t.Fatal(errs)
	}
	out, err := NewEngine(rs, Options{}).Evaluate(t.Context(), core.PolicyInput{
		Version: core.Version{Ref: core.PackageRef{Format: core.FormatNPM, Name: "a"}, Name: "1.0.0"}, Feed: feeds["sandbox"], Now: now,
		Scans: []core.ScanVerdict{pass("a")},
		HumanRejection: &core.Decision{Kind: core.DecisionReject, Decider: core.Principal{Subject: "oidc:bob", Kind: core.PrincipalUser},
			Reason: "typosquat", DecidedAt: now},
	})
	if err != nil {
		t.Fatal(err)
	}
	want := "auto-approve blocked: rejected by oidc:bob on 2026-12-08 (typosquat)"
	if out.Kind != core.OutcomeNeedsReview || !slices.Contains(out.Reasons, want) || out.ExpiresAt != nil {
		t.Fatalf("got %+v", out)
	}
}
