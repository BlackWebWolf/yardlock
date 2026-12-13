package telemetry_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/prometheus/client_golang/prometheus"
	"go.opentelemetry.io/otel/trace"

	"github.com/BlackWebWolf/yardlock/internal/telemetry"
)

func noEnv(string) string { return "" }

func scrape(t *testing.T, p *telemetry.Provider) string {
	t.Helper()
	rec := httptest.NewRecorder()
	p.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d: %s", rec.Code, rec.Body)
	}
	return rec.Body.String()
}

func TestPrometheusServesLegacyAndOTelMetrics(t *testing.T) {
	ctx := context.Background()
	p, err := telemetry.Setup(ctx, telemetry.Options{Role: "jobs", Version: "1.2.3", Getenv: noEnv})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = p.Shutdown(ctx) })
	if p.OTLP() {
		t.Fatal("OTLP on without an endpoint")
	}
	legacy := prometheus.NewCounter(prometheus.CounterOpts{Name: "yardlock_legacy_total", Help: "x"})
	p.Registry.MustRegister(legacy)
	legacy.Inc()
	c, err := p.Meter().Int64Counter("yardlock.test.things", metricUnit("{thing}"))
	if err != nil {
		t.Fatal(err)
	}
	c.Add(ctx, 2)
	h, err := p.Meter().Float64Histogram("yardlock.test.duration", metricUnitF("s"))
	if err != nil {
		t.Fatal(err)
	}
	h.Record(ctx, 0.5)

	body := scrape(t, p)
	for _, want := range []string{
		"yardlock_legacy_total 1",
		"yardlock_test_things_total 2",
		"yardlock_test_duration_seconds_count 1",
		"go_goroutines",
		`yardlock_role="jobs"`,
		`service_version="1.2.3"`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("/metrics lacks %q", want)
		}
	}
	if strings.Contains(body, "otel_scope_name") {
		t.Error("scope labels exported; they double every series for no gain")
	}
}

func TestOTLPPushIncludesBridgedLegacyMetrics(t *testing.T) {
	var mu sync.Mutex
	var bodies [][]byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		bodies = append(bodies, append([]byte(r.URL.Path+" "), b...))
		mu.Unlock()
	}))
	t.Cleanup(srv.Close)
	t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", srv.URL)
	t.Setenv("OTEL_TRACES_EXPORTER", "none")
	ctx := context.Background()
	p, err := telemetry.Setup(ctx, telemetry.Options{Role: "serve"})
	if err != nil {
		t.Fatal(err)
	}
	if !p.OTLP() {
		t.Fatal("OTLP off with an endpoint set")
	}
	legacy := prometheus.NewCounter(prometheus.CounterOpts{Name: "yardlock_legacy_total", Help: "x"})
	p.Registry.MustRegister(legacy)
	legacy.Inc()
	c, _ := p.Meter().Int64Counter("yardlock.test.things")
	c.Add(ctx, 1)
	if err := p.Shutdown(ctx); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	all := bytes.Join(bodies, nil)
	for _, want := range []string{"/v1/metrics", "yardlock.test.things", "yardlock_legacy_total", "yardlock.role"} {
		if !bytes.Contains(all, []byte(want)) {
			t.Errorf("OTLP export lacks %q", want)
		}
	}
	if bytes.Contains(all, []byte("/v1/traces")) {
		t.Error("traces exported with OTEL_TRACES_EXPORTER=none")
	}
}

func TestNilProviderRecordsNothing(t *testing.T) {
	var p *telemetry.Provider
	c, err := p.Meter().Int64Counter("x")
	if err != nil {
		t.Fatal(err)
	}
	c.Add(context.Background(), 1)
	if err := p.Shutdown(context.Background()); err != nil {
		t.Fatal(err)
	}
	_ = scrape(t, p)
}

func TestLogHandlerAddsTraceIDs(t *testing.T) {
	var buf bytes.Buffer
	log := slog.New(telemetry.LogHandler(slog.NewJSONHandler(&buf, nil))).With("role", "jobs")
	tid, _ := trace.TraceIDFromHex("4bf92f3577b34da6a3ce929d0e0e4736")
	sid, _ := trace.SpanIDFromHex("00f067aa0ba902b7")
	ctx := trace.ContextWithSpanContext(context.Background(), trace.NewSpanContext(trace.SpanContextConfig{TraceID: tid, SpanID: sid}))
	log.InfoContext(ctx, "with span")
	log.Info("without span")
	lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
	var first, second map[string]any
	if err := json.Unmarshal([]byte(lines[0]), &first); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal([]byte(lines[1]), &second); err != nil {
		t.Fatal(err)
	}
	if first["trace_id"] != tid.String() || first["span_id"] != sid.String() || first["role"] != "jobs" {
		t.Fatalf("with span: %v", first)
	}
	if _, ok := second["trace_id"]; ok {
		t.Fatalf("without span: %v", second)
	}
}
