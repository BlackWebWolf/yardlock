package noop

import (
	"context"
	"time"

	"github.com/BlackWebWolf/yardlock/internal/check"
	"github.com/BlackWebWolf/yardlock/internal/core"
)

// Check is inert: it never satisfies a policy requirement (F11).
var Check = check.Descriptor{
	Name:    "noop",
	Formats: []core.Format{core.FormatTerraform, core.FormatNPM, core.FormatOCI, core.FormatRaw, core.FormatGo, core.FormatTerraformModule, core.FormatHelm},
	Doc:     "test check that always passes; satisfies no requirement",
	Inert:   true,
	New:     func(check.Deps) (core.Scanner, error) { return Scanner{}, nil },
}

type Scanner struct{}

func (Scanner) Name() string             { return "noop" }
func (Scanner) Applies(core.Format) bool { return true }

func (Scanner) Scan(_ context.Context, _ core.Artifact) (core.ScanVerdict, error) {
	now := time.Now()
	return core.ScanVerdict{Scanner: "noop", Status: core.VerdictPass, Summary: "no-op scanner", StartedAt: now, FinishedAt: now}, nil
}
