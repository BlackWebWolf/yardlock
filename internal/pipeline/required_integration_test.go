//go:build integration

package pipeline_test

import (
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/BlackWebWolf/yardlock/internal/core"
	"github.com/BlackWebWolf/yardlock/internal/pipeline"
	"github.com/BlackWebWolf/yardlock/internal/policy"
)

// requiring always auto-approves but declares required scanners, so only the pipeline guard can stop it.
type requiring struct {
	policyFn
	names []string
}

func (r requiring) UnmetRequirements(_ core.Format, _ string, ran map[string]core.VerdictStatus) []string {
	var out []string
	for _, n := range r.names {
		if _, ok := ran[n]; !ok {
			out = append(out, n)
		}
	}
	return out
}

func (e *env) scannedAs(v core.Version, st core.VerdictStatus, summary string) {
	e.t.Helper()
	cur, err := e.cat.GetVersionByID(ctx, v.ID)
	if err != nil {
		e.t.Fatal(err)
	}
	err = e.cat.SaveScan(ctx, v.ID, core.ScanVerdict{VersionID: v.ID, Digest: cur.Digest, Scanner: core.CombinedScanner, Status: st,
		Summary: summary, FinishedAt: time.Now().Add(time.Second), KeyID: "k", SignedAt: time.Now(), Signature: make([]byte, 64)})
	if err != nil {
		e.t.Fatal(err)
	}
}

func (e *env) withPolicy(pol core.PolicyEngine) {
	e.p = pipeline.New(pipeline.Config{
		Store: e.cat, Adapters: map[core.Format]core.FormatAdapter{core.FormatRaw: e.ad}, Policy: pol,
		Queue: e.q, Notifier: e.n, VerifyScan: func(core.ScanVerdict) bool { return true },
		Permanent: func(err error) bool { return errors.Is(err, errBadSig) },
	})
}

func TestPipelineRequiredScanners(t *testing.T) {
	e := setup(t)
	approve := core.Outcome{Kind: core.OutcomeAutoApprove, Reasons: []string{"clean"}, RuleIDs: []string{"r1"}}
	run := func(summary string) (core.Version, core.RequestItem) {
		t.Helper()
		r, v := e.request("sandbox")
		e.fetch(r)
		e.scannedAs(v, core.VerdictPass, summary)
		e.evaluate(r)
		return v, e.item(r)
	}

	t.Run("guard refuses integrity only", func(t *testing.T) {
		e.withPolicy(requiring{policyFn(func(core.PolicyInput) core.Outcome { return approve }), []string{"integrity", "trivy"}})
		v, it := run("integrity=pass")
		if e.state(v) != core.StateNeedsReview || it.Outcome.Kind != core.OutcomeNeedsReview ||
			!slices.Contains(it.Outcome.RuleIDs, core.RuleRequiredMissing) {
			t.Fatalf("state %s outcome %+v", e.state(v), it.Outcome)
		}
		v, it = run("integrity=pass, trivy=pass")
		if e.state(v) != core.StateApproved || it.Outcome.Kind != core.OutcomeAutoApprove {
			t.Fatalf("all pass: state %s outcome %+v", e.state(v), it.Outcome)
		}
	})

	t.Run("real policy", func(t *testing.T) {
		rs, errs := policy.CompileFile([]byte(`
required_scanners: {npm: [integrity, osv], oci: [integrity, trivy], terraform: [integrity], raw: [integrity], go: [integrity], terraform-module: [integrity], helm: [integrity]}
rules:
  - {id: open, when: {scan: {status: [pass]}}, action: auto-approve}
default: {action: review}
`))
		if errs != nil {
			t.Fatal(errs)
		}
		e.withPolicy(policy.NewEngine(rs, policy.Options{}))
		v, it := run("noop=pass")
		if e.state(v) != core.StateNeedsReview || !slices.Contains(it.Outcome.RuleIDs, core.RuleRequiredMissing) {
			t.Fatalf("noop only: state %s outcome %+v", e.state(v), it.Outcome)
		}
		v, it = run("integrity=pass")
		if e.state(v) != core.StateApproved || !slices.ContainsFunc(it.Outcome.Reasons, func(r string) bool {
			return r == "checked: integrity=pass; required: integrity (by integrity); no vulnerability scan"
		}) {
			t.Fatalf("integrity: state %s outcome %+v", e.state(v), it.Outcome)
		}
	})
}
