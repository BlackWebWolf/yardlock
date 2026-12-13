package scan

import (
	"context"
	"time"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"

	"github.com/BlackWebWolf/yardlock/internal/core"
	"github.com/BlackWebWolf/yardlock/internal/telemetry"
)

// Metrics are the scan worker's instruments; a nil *Metrics records nothing.
type Metrics struct {
	scan    metric.Float64Histogram
	check   metric.Float64Histogram
	size    metric.Float64Histogram
	verdict metric.Int64Counter
}

func NewMetrics(m metric.Meter) *Metrics {
	return &Metrics{
		scan: telemetry.Must(m.Float64Histogram("yardlock.scan.duration",
			metric.WithDescription("Time to run every applicable check on one version, by format and combined status."),
			metric.WithUnit("s"), metric.WithExplicitBucketBoundaries(telemetry.ScanSeconds...))),
		check: telemetry.Must(m.Float64Histogram("yardlock.scan.check.duration",
			metric.WithDescription("Time one check took, by check, format, status and error type (timeout, failure)."),
			metric.WithUnit("s"), metric.WithExplicitBucketBoundaries(telemetry.ScanSeconds...))),
		size: telemetry.Must(m.Float64Histogram("yardlock.scan.artifact.size",
			metric.WithDescription("Size of the versions scanned, by format."),
			metric.WithUnit("By"), metric.WithExplicitBucketBoundaries(telemetry.Bytes...))),
		verdict: telemetry.Must(m.Int64Counter("yardlock.scan.verdicts",
			metric.WithDescription("Signed scan verdicts saved, by format and combined status."), metric.WithUnit("{verdict}"))),
	}
}

func (m *Metrics) scanned(ctx context.Context, format core.Format, status core.VerdictStatus, d time.Duration) {
	if m == nil {
		return
	}
	m.scan.Record(ctx, d.Seconds(), metric.WithAttributes(attribute.String("format", string(format)), attribute.String("status", string(status))))
}

// checked records one check; errType is "" on success, "timeout" or "failure" when the check produced no verdict.
func (m *Metrics) checked(ctx context.Context, check string, format core.Format, status core.VerdictStatus, errType string, d time.Duration) {
	if m == nil {
		return
	}
	attrs := []attribute.KeyValue{attribute.String("check", check), attribute.String("format", string(format)), attribute.String("status", string(status))}
	if errType != "" {
		attrs = append(attrs, attribute.String("error.type", errType))
	}
	m.check.Record(ctx, d.Seconds(), metric.WithAttributes(attrs...))
}

func (m *Metrics) saved(ctx context.Context, v core.Version, files []core.VersionFile, status core.VerdictStatus) {
	if m == nil {
		return
	}
	size := v.Size
	var sum int64
	for _, f := range files {
		sum += f.Size
	}
	f := attribute.String("format", string(v.Ref.Format))
	m.size.Record(ctx, float64(max(size, sum)), metric.WithAttributes(f))
	m.verdict.Add(ctx, 1, metric.WithAttributes(f, attribute.String("status", string(status))))
}
