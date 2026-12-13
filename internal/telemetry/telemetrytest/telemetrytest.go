// Package telemetrytest collects what instruments recorded, for tests.
package telemetrytest

import (
	"context"
	"testing"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
)

// Reader is an in-memory metric pipeline.
type Reader struct {
	reader *sdkmetric.ManualReader
	mp     *sdkmetric.MeterProvider
}

func New() *Reader {
	r := sdkmetric.NewManualReader()
	return &Reader{reader: r, mp: sdkmetric.NewMeterProvider(sdkmetric.WithReader(r))}
}

func (r *Reader) Meter() metric.Meter { return r.mp.Meter("test") }

// Collect returns every metric recorded so far, by name.
func (r *Reader) Collect(t testing.TB) map[string]metricdata.Metrics {
	t.Helper()
	var rm metricdata.ResourceMetrics
	if err := r.reader.Collect(context.Background(), &rm); err != nil {
		t.Fatalf("collect: %v", err)
	}
	out := map[string]metricdata.Metrics{}
	for _, sm := range rm.ScopeMetrics {
		for _, m := range sm.Metrics {
			out[m.Name] = m
		}
	}
	return out
}

// Point is one data point flattened: its attributes and value (sum, gauge value or histogram count).
type Point struct {
	Attrs map[string]string
	Value float64
	// Sum is the histogram sum; zero for other kinds.
	Sum float64
}

// Points flattens the data points of the named metric; nil when it recorded nothing.
func (r *Reader) Points(t testing.TB, name string) []Point {
	t.Helper()
	m, ok := r.Collect(t)[name]
	if !ok {
		return nil
	}
	var out []Point
	switch d := m.Data.(type) {
	case metricdata.Sum[int64]:
		for _, p := range d.DataPoints {
			out = append(out, Point{Attrs: attrs(p.Attributes), Value: float64(p.Value)})
		}
	case metricdata.Sum[float64]:
		for _, p := range d.DataPoints {
			out = append(out, Point{Attrs: attrs(p.Attributes), Value: p.Value})
		}
	case metricdata.Gauge[int64]:
		for _, p := range d.DataPoints {
			out = append(out, Point{Attrs: attrs(p.Attributes), Value: float64(p.Value)})
		}
	case metricdata.Gauge[float64]:
		for _, p := range d.DataPoints {
			out = append(out, Point{Attrs: attrs(p.Attributes), Value: p.Value})
		}
	case metricdata.Histogram[float64]:
		for _, p := range d.DataPoints {
			out = append(out, Point{Attrs: attrs(p.Attributes), Value: float64(p.Count), Sum: p.Sum})
		}
	default:
		t.Fatalf("%s: unsupported data %T", name, m.Data)
	}
	return out
}

// Find returns the point whose attributes include every pair in want.
func Find(points []Point, want map[string]string) (Point, bool) {
outer:
	for _, p := range points {
		for k, v := range want {
			if p.Attrs[k] != v {
				continue outer
			}
		}
		return p, true
	}
	return Point{}, false
}

func attrs(s attribute.Set) map[string]string {
	out := map[string]string{}
	for _, kv := range s.ToSlice() {
		out[string(kv.Key)] = kv.Value.String()
	}
	return out
}
