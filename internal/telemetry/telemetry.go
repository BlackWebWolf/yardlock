// Package telemetry sets up OpenTelemetry metrics and traces for a Yardlock process.
//
// Every process has one MeterProvider. Its metrics are exported two ways:
//   - Prometheus: /metrics on YARDLOCK_METRICS_ADDR, always. The client_golang collectors registered on
//     Registry (yardlock_http_*, yardlock_digest_mismatch_total, Go runtime, ...) are served next to the
//     OpenTelemetry instruments.
//   - OTLP/HTTP push: when OTEL_EXPORTER_OTLP_ENDPOINT (or the _METRICS_ variant) is set. The Registry
//     collectors are bridged into the same push, so a collector, Grafana Alloy or the Datadog Agent receives
//     every metric without scraping.
//
// Traces are pushed over OTLP/HTTP when OTEL_EXPORTER_OTLP_ENDPOINT (or the _TRACES_ variant) is set.
// All other OTEL_* variables (headers, temporality, interval, resource attributes) are honored by the SDK.
package telemetry

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	promBridge "go.opentelemetry.io/contrib/bridges/prometheus"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/exporters/otlp/otlpmetric/otlpmetrichttp"
	"go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracehttp"
	otelprom "go.opentelemetry.io/otel/exporters/prometheus"
	"go.opentelemetry.io/otel/metric"
	"go.opentelemetry.io/otel/metric/noop"
	"go.opentelemetry.io/otel/propagation"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/resource"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
)

// ScopeName is the instrumentation scope of every Yardlock instrument.
const ScopeName = "github.com/BlackWebWolf/yardlock"

type Options struct {
	// Role is the process role (serve, scan, jobs); exported as the yardlock.role resource attribute.
	Role    string
	Version string
	// Getenv reads the OTEL_* variables; nil = os.Getenv.
	Getenv func(string) string
	// Global installs the providers as the OpenTelemetry globals (otelhttp and the job/scan spans use them).
	// Processes set it; tests leave it off.
	Global bool
}

// Provider owns the metric (and trace) pipeline of one process. A nil *Provider is valid: it records nothing.
type Provider struct {
	// Registry receives client_golang collectors; they are served on /metrics and bridged into OTLP.
	Registry *prometheus.Registry
	meters   *sdkmetric.MeterProvider
	gatherer prometheus.Gatherers
	otlp     bool
	shutdown []func(context.Context) error
}

// Setup builds the providers. OTLP export is on only when an endpoint is configured.
func Setup(ctx context.Context, o Options) (*Provider, error) {
	getenv := o.Getenv
	if getenv == nil {
		getenv = os.Getenv
	}
	res, err := newResource(ctx, o)
	if err != nil {
		return nil, err
	}
	p := &Provider{Registry: prometheus.NewRegistry()}
	p.Registry.MustRegister(collectors.NewGoCollector(), collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}))

	otelReg := prometheus.NewRegistry()
	promExp, err := otelprom.New(otelprom.WithRegisterer(otelReg), otelprom.WithoutScopeInfo())
	if err != nil {
		return nil, fmt.Errorf("prometheus exporter: %w", err)
	}
	p.gatherer = prometheus.Gatherers{p.Registry, otelReg}
	mopts := []sdkmetric.Option{sdkmetric.WithResource(res), sdkmetric.WithReader(promExp)}
	if exportEnabled(getenv, "METRICS") {
		exp, err := otlpmetrichttp.New(ctx)
		if err != nil {
			return nil, fmt.Errorf("otlp metric exporter: %w", err)
		}
		mopts = append(mopts, sdkmetric.WithReader(sdkmetric.NewPeriodicReader(exp,
			sdkmetric.WithProducer(promBridge.NewMetricProducer(promBridge.WithGatherer(p.Registry))))))
		p.otlp = true
	}
	p.meters = sdkmetric.NewMeterProvider(mopts...)
	p.shutdown = append(p.shutdown, p.meters.Shutdown)

	if exportEnabled(getenv, "TRACES") {
		exp, err := otlptracehttp.New(ctx)
		if err != nil {
			return nil, errors.Join(fmt.Errorf("otlp trace exporter: %w", err), p.Shutdown(ctx))
		}
		tp := sdktrace.NewTracerProvider(sdktrace.WithBatcher(exp), sdktrace.WithResource(res))
		p.shutdown = append(p.shutdown, tp.Shutdown)
		if o.Global {
			otel.SetTracerProvider(tp)
		}
	}
	if o.Global {
		otel.SetMeterProvider(p.meters)
		otel.SetTextMapPropagator(propagation.NewCompositeTextMapPropagator(propagation.TraceContext{}, propagation.Baggage{}))
	}
	return p, nil
}

// exportEnabled reports whether OTLP export of a signal (METRICS or TRACES) is configured: an endpoint is
// set and OTEL_<signal>_EXPORTER is not "none".
func exportEnabled(getenv func(string) string, signal string) bool {
	if strings.EqualFold(strings.TrimSpace(getenv("OTEL_"+signal+"_EXPORTER")), "none") {
		return false
	}
	return getenv("OTEL_EXPORTER_OTLP_ENDPOINT") != "" || getenv("OTEL_EXPORTER_OTLP_"+signal+"_ENDPOINT") != ""
}

func newResource(ctx context.Context, o Options) (*resource.Resource, error) {
	attrs := []attribute.KeyValue{attribute.String("service.name", "yardlock")}
	if o.Version != "" {
		attrs = append(attrs, attribute.String("service.version", o.Version))
	}
	if o.Role != "" {
		attrs = append(attrs, attribute.String("yardlock.role", o.Role))
	}
	if h, err := os.Hostname(); err == nil {
		attrs = append(attrs, attribute.String("service.instance.id", h))
	}
	// Later options win: OTEL_SERVICE_NAME and OTEL_RESOURCE_ATTRIBUTES override the defaults above.
	res, err := resource.New(ctx, resource.WithAttributes(attrs...), resource.WithTelemetrySDK(), resource.WithFromEnv())
	if err != nil && !errors.Is(err, resource.ErrPartialResource) {
		return nil, fmt.Errorf("otel resource: %w", err)
	}
	return res, nil
}

// MeterProvider is the provider instruments are created from; a no-op one for a nil Provider.
func (p *Provider) MeterProvider() metric.MeterProvider {
	if p == nil || p.meters == nil {
		return noop.NewMeterProvider()
	}
	return p.meters
}

// Meter returns the Yardlock meter.
func (p *Provider) Meter() metric.Meter { return p.MeterProvider().Meter(ScopeName) }

// Gatherer serves both the client_golang collectors and the OpenTelemetry instruments.
func (p *Provider) Gatherer() prometheus.Gatherer {
	if p == nil {
		return prometheus.NewRegistry()
	}
	return p.gatherer
}

// Handler serves /metrics.
func (p *Provider) Handler() http.Handler {
	return promhttp.HandlerFor(p.Gatherer(), promhttp.HandlerOpts{})
}

// OTLP reports whether metrics are pushed over OTLP.
func (p *Provider) OTLP() bool { return p != nil && p.otlp }

// Shutdown flushes pending OTLP exports.
func (p *Provider) Shutdown(ctx context.Context) error {
	if p == nil {
		return nil
	}
	var errs []error
	for i := len(p.shutdown) - 1; i >= 0; i-- {
		errs = append(errs, p.shutdown[i](ctx))
	}
	p.shutdown = nil
	return errors.Join(errs...)
}
