package pinning

import (
	"context"
	"errors"
	"time"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"

	"github.com/BlackWebWolf/yardlock/internal/core"
	"github.com/BlackWebWolf/yardlock/internal/telemetry"
)

// Fetch results recorded on yardlock.upstream.fetch.duration.
const (
	FetchDownloaded = "downloaded" // bytes streamed from upstream into quarantine
	FetchCached     = "cached"     // already pinned and stored; nothing downloaded
	FetchMismatch   = "mismatch"   // upstream bytes differ from the pin
	FetchTooLarge   = "too_large"
	FetchError      = "error"
)

type fetchMetrics struct {
	format   attribute.KeyValue
	duration metric.Float64Histogram
	bytes    metric.Int64Counter
}

func newFetchMetrics(m metric.Meter, format string) *fetchMetrics {
	return &fetchMetrics{
		format: attribute.String("format", format),
		duration: telemetry.Must(m.Float64Histogram("yardlock.upstream.fetch.duration",
			metric.WithDescription("Time to fetch one upstream file into quarantine, lock wait included, by format and result."),
			metric.WithUnit("s"), metric.WithExplicitBucketBoundaries(telemetry.FastSeconds...))),
		bytes: telemetry.Must(m.Int64Counter("yardlock.upstream.fetch.bytes",
			metric.WithDescription("Bytes downloaded from upstream registries, by format."), metric.WithUnit("By"))),
	}
}

// start returns the func Fetch defers to record its result; nil metrics record nothing.
func (m *fetchMetrics) start(ctx context.Context) func(**teeHash, *error) {
	if m == nil {
		return func(**teeHash, *error) {}
	}
	begin := time.Now()
	return func(tee **teeHash, errp *error) {
		err := *errp
		result := FetchError
		switch {
		case err == nil && *tee == nil:
			result = FetchCached
		case err == nil:
			result = FetchDownloaded
		case errors.Is(err, core.ErrDigestMismatch):
			result = FetchMismatch
		case errors.Is(err, ErrTooLarge):
			result = FetchTooLarge
		}
		if *tee != nil && (*tee).n > 0 {
			m.bytes.Add(ctx, (*tee).n, metric.WithAttributes(m.format))
		}
		m.duration.Record(ctx, time.Since(begin).Seconds(), metric.WithAttributes(m.format, attribute.String("result", result)))
	}
}
