package noop

import (
	"context"
	"time"

	"github.com/BlackWebWolf/yardlock/internal/core"
)

type Scanner struct{}

func (Scanner) Name() string             { return "noop" }
func (Scanner) Applies(core.Format) bool { return true }

func (Scanner) Scan(_ context.Context, _ core.Artifact) (core.ScanVerdict, error) {
	now := time.Now()
	return core.ScanVerdict{Scanner: "noop", Status: core.VerdictPass, Summary: "no-op scanner", StartedAt: now, FinishedAt: now}, nil
}
