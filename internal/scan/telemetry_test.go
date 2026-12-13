package scan

import (
	"context"
	"errors"
	"testing"

	"github.com/BlackWebWolf/yardlock/internal/core"
	"github.com/BlackWebWolf/yardlock/internal/telemetry/telemetrytest"
)

func TestRunnerRecordsScanAndCheckMetrics(t *testing.T) {
	pass := &fakeScanner{name: "fast", format: core.FormatNPM, fn: func(context.Context, core.Artifact) (core.ScanVerdict, error) {
		return core.ScanVerdict{Status: core.VerdictPass}, nil
	}}
	slow := &fakeScanner{name: "slow", format: core.FormatNPM, fn: func(ctx context.Context, _ core.Artifact) (core.ScanVerdict, error) {
		<-ctx.Done()
		return core.ScanVerdict{}, ctx.Err()
	}}
	broken := &fakeScanner{name: "broken", format: core.FormatNPM, fn: func(context.Context, core.Artifact) (core.ScanVerdict, error) {
		return core.ScanVerdict{}, errors.New("exit 2")
	}}
	r, _, _ := setup(t, pass, slow, broken)
	m := telemetrytest.New()
	r.Metrics = NewMetrics(m.Meter())
	run(t, r)

	checks := m.Points(t, "yardlock.scan.check.duration")
	for name, want := range map[string]map[string]string{
		"fast":   {"check": "fast", "format": "npm", "status": "pass"},
		"slow":   {"check": "slow", "status": "error", "error.type": "timeout"},
		"broken": {"check": "broken", "status": "error", "error.type": "failure"},
	} {
		if _, ok := telemetrytest.Find(checks, want); !ok {
			t.Errorf("%s: no point with %v in %+v", name, want, checks)
		}
	}
	if p, ok := telemetrytest.Find(checks, map[string]string{"check": "fast"}); ok && p.Attrs["error.type"] != "" {
		t.Errorf("passing check has an error type: %v", p.Attrs)
	}
	if _, ok := telemetrytest.Find(m.Points(t, "yardlock.scan.duration"), map[string]string{"format": "npm", "status": "error"}); !ok {
		t.Error("combined scan duration missing")
	}
	size := m.Points(t, "yardlock.scan.artifact.size")
	if len(size) != 1 || size[0].Sum != float64(len("payload")) {
		t.Errorf("artifact size: %+v", size)
	}
	if _, ok := telemetrytest.Find(m.Points(t, "yardlock.scan.verdicts"), map[string]string{"status": "error"}); !ok {
		t.Error("saved verdict not counted")
	}
}
