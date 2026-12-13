package telemetry_test

import "go.opentelemetry.io/otel/metric"

func metricUnit(u string) metric.Int64CounterOption      { return metric.WithUnit(u) }
func metricUnitF(u string) metric.Float64HistogramOption { return metric.WithUnit(u) }
