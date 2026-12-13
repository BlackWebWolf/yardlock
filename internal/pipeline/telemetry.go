package pipeline

import (
	"context"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"

	"github.com/BlackWebWolf/yardlock/internal/core"
	"github.com/BlackWebWolf/yardlock/internal/telemetry"
)

// Metrics are the pipeline's instruments; a nil *Metrics records nothing.
type Metrics struct {
	outcomes metric.Int64Counter
	rules    metric.Int64Counter
}

func NewMetrics(m metric.Meter) *Metrics {
	return &Metrics{
		outcomes: telemetry.Must(m.Int64Counter("yardlock.pipeline.outcomes",
			metric.WithDescription("Policy outcomes applied to request items, by format and outcome (auto_approve, needs_review, reject, hold)."),
			metric.WithUnit("{item}"))),
		rules: telemetry.Must(m.Int64Counter("yardlock.pipeline.rule_hits",
			metric.WithDescription("Rules behind applied outcomes, by rule id and outcome: why items are held, reviewed or rejected."),
			metric.WithUnit("{hit}"))),
	}
}

func (m *Metrics) outcome(ctx context.Context, f core.Format, o core.Outcome) {
	if m == nil {
		return
	}
	kind := attribute.String("outcome", string(o.Kind))
	m.outcomes.Add(ctx, 1, metric.WithAttributes(attribute.String("format", string(f)), kind))
	for _, r := range o.RuleIDs {
		m.rules.Add(ctx, 1, metric.WithAttributes(attribute.String("rule", r), kind))
	}
}
