package policy

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/BlackWebWolf/yardlock/internal/core"
)

const seeders = "yardlock-seeders"

// standardWithSeedGate is examples/policy/standard.yaml with the commented prod seed gate enabled.
func standardWithSeedGate(t *testing.T, gate bool) *Engine {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", "examples", "policy", "standard.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	src := string(data)
	if gate {
		const commented = "    # seed: {groups: [yardlock-seeders], until: 2027-01-31}"
		if !strings.Contains(src, commented) {
			t.Fatal("standard.yaml lost its commented prod seed gate")
		}
		src = strings.Replace(src, commented, "    seed: {groups: [yardlock-seeders], until: 2027-01-31}", 1)
	}
	rs, errs := CompileFile([]byte(src))
	if errs != nil {
		t.Fatal(errs)
	}
	return NewEngine(rs, Options{Baseline: func(context.Context, core.Feed, core.PackageRef) ([]string, error) { return nil, nil }})
}

type seedCase struct {
	v     core.Version
	scans []core.ScanVerdict
	clean bool
}

// lockfile is 50 npm packages already in use: every fifth has a high finding, every seventh a warn verdict.
func lockfile(e *Engine) []seedCase {
	var out []seedCase
	for i := range 50 {
		v := core.Version{Ref: core.PackageRef{Format: core.FormatNPM, Name: fmt.Sprintf("dep-%02d", i)}, Name: "1.2.3",
			State: core.StateQuarantined, UpstreamPublishedAt: ago(200 * day)}
		vuln := withSev("osv", core.VerdictPass, core.SeverityLow)
		c := seedCase{v: v, clean: true}
		switch {
		case i%5 == 0:
			vuln, c.clean = withSev("osv", core.VerdictPass, core.SeverityHigh), false
		case i%7 == 0:
			vuln, c.clean = withSev("osv", core.VerdictWarn, core.SeverityMedium), false
		}
		c.scans = withRequired(e, core.FormatNPM, "prod", []core.ScanVerdict{pass("integrity"), vuln})
		out = append(out, c)
	}
	return out
}

func seedInput(c seedCase, requester core.Principal, kind core.RequestKind) core.PolicyInput {
	return core.PolicyInput{Version: c.v, Feed: feeds["prod"], Requester: requester, RequestKind: kind,
		RequestedAt: now.Add(-time.Hour), Scans: c.scans, Now: now}
}

func TestSeedLockfileIntoProd(t *testing.T) {
	seeder := core.Principal{Subject: "oidc:sam", Groups: []string{"dev", seeders}}
	tally := func(t *testing.T, e *Engine, requester core.Principal, kind core.RequestKind) (auto, review int) {
		t.Helper()
		for _, c := range lockfile(e) {
			out, err := e.Evaluate(t.Context(), seedInput(c, requester, kind))
			if err != nil {
				t.Fatal(err)
			}
			switch out.Kind {
			case core.OutcomeAutoApprove:
				if !c.clean || !slices.Contains(out.RuleIDs, "seed-baseline") {
					t.Fatalf("%s auto-approved: %v %v", c.v.Ref.Name, out.RuleIDs, out.Reasons)
				}
				auto++
			case core.OutcomeNeedsReview:
				review++
			default:
				t.Fatalf("%s: %s %v", c.v.Ref.Name, out.Kind, out.Reasons)
			}
		}
		return auto, review
	}

	t.Run("gate configured: clean auto, flagged review", func(t *testing.T) {
		auto, review := tally(t, standardWithSeedGate(t, true), seeder, core.RequestSeed)
		if auto != 34 || review != 16 {
			t.Fatalf("auto %d review %d, want 34 and 16", auto, review)
		}
	})
	for name, x := range map[string]struct {
		gate bool
		who  core.Principal
		kind core.RequestKind
	}{
		"no gate":                 {false, seeder, core.RequestSeed},
		"requester not a seeder":  {true, core.Principal{Subject: "oidc:dev", Groups: []string{"dev"}}, core.RequestSeed},
		"normal request":          {true, seeder, core.RequestNormal},
		"break_glass is not seed": {true, seeder, core.RequestBreakGlass},
	} {
		t.Run(name+": all review", func(t *testing.T) {
			if auto, review := tally(t, standardWithSeedGate(t, x.gate), x.who, x.kind); auto != 0 || review != 50 {
				t.Fatalf("auto %d review %d", auto, review)
			}
		})
	}

	t.Run("seed filed after the window", func(t *testing.T) {
		e := standardWithSeedGate(t, true)
		c := lockfile(e)[1]
		in := seedInput(c, seeder, core.RequestSeed)
		in.RequestedAt = time.Date(2027, 2, 1, 0, 0, 0, 0, time.UTC)
		in.Now = in.RequestedAt.Add(time.Hour)
		if out, _ := e.Evaluate(t.Context(), in); out.Kind != core.OutcomeNeedsReview {
			t.Fatalf("after window: %s %v", out.Kind, out.RuleIDs)
		}
		in.RequestedAt = time.Date(2027, 1, 31, 23, 0, 0, 0, time.UTC)
		if out, _ := e.Evaluate(t.Context(), in); out.Kind != core.OutcomeAutoApprove {
			t.Fatalf("last day of window: %s %v", out.Kind, out.RuleIDs)
		}
		in.RequestedAt = time.Time{}
		if out, _ := e.Evaluate(t.Context(), in); out.Kind != core.OutcomeNeedsReview {
			t.Fatalf("unknown filing time: %s %v", out.Kind, out.RuleIDs)
		}
	})

	t.Run("required checks still apply", func(t *testing.T) {
		e := standardWithSeedGate(t, true)
		c := lockfile(e)[1]
		c.scans = []core.ScanVerdict{pass("integrity"), pass("osv")}
		out, err := e.Evaluate(t.Context(), seedInput(c, seeder, core.RequestSeed))
		if err != nil {
			t.Fatal(err)
		}
		if out.Kind != core.OutcomeNeedsReview || !slices.Contains(out.RuleIDs, RuleRequiredMissing) {
			t.Fatalf("missing malware check: %s %v", out.Kind, out.RuleIDs)
		}
		c.scans = nil
		if out, _ := e.Evaluate(t.Context(), seedInput(c, seeder, core.RequestSeed)); out.Kind != core.OutcomeNeedsReview {
			t.Fatalf("no scans: %s %v", out.Kind, out.RuleIDs)
		}
	})

	t.Run("staging has no gate", func(t *testing.T) {
		e := standardWithSeedGate(t, true)
		in := seedInput(lockfile(e)[1], seeder, core.RequestSeed)
		in.Feed = feeds["staging"]
		if out, _ := e.Evaluate(t.Context(), in); out.Kind != core.OutcomeNeedsReview {
			t.Fatalf("staging: %s %v", out.Kind, out.RuleIDs)
		}
	})
}

func TestSeedGateCompile(t *testing.T) {
	const base = "required_scanners: {npm: [integrity], oci: [integrity], terraform: [integrity], raw: [integrity], go: [integrity], terraform-module: [integrity], helm: [integrity]}\n"
	ok := map[string]string{
		"groups only": "feeds: {prod: {seed: {groups: [a]}}}\nrules: [{id: s, when: {kind: [seed]}, action: auto-approve}]\n",
		"until only":  "feeds: {prod: {seed: {until: 2027-01-31}}}\nrules: [{id: s, when: {kind: [seed, normal]}, action: review}]\n",
		"rfc3339":     "feeds: {prod: {seed: {until: \"2027-01-31T12:00:00Z\"}}}\n",
	}
	for name, doc := range ok {
		if _, errs := CompileFile([]byte(base + doc + "default: {action: review}\n")); errs != nil {
			t.Errorf("%s: %v", name, errs)
		}
	}
	bad := map[string]string{
		"open gate":     "feeds: {prod: {seed: {}}}\n",
		"bad until":     "feeds: {prod: {seed: {until: next week}}}\n",
		"empty group":   "feeds: {prod: {seed: {groups: [\"\"]}}}\n",
		"renewal kind":  "rules: [{id: r, when: {kind: [renewal]}, action: auto-approve}]\n",
		"unknown kind":  "rules: [{id: r, when: {kind: [urgent]}, action: review}]\n",
		"default kind":  "default: {action: review, when: {kind: [seed]}}\n",
		"unknown field": "feeds: {prod: {seed: {group: [a]}}}\n",
	}
	for name, doc := range bad {
		if !strings.HasPrefix(doc, "default:") {
			doc += "default: {action: review}\n"
		}
		if _, errs := CompileFile([]byte(base + doc)); errs == nil {
			t.Errorf("%s: compiled", name)
		}
	}
}
