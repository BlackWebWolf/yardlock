package server

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func newTest() *Server {
	return New(Options{Logger: slog.New(slog.NewTextHandler(io.Discard, nil)), Addr: "127.0.0.1:0", MetricsAddr: "127.0.0.1:0"})
}

func get(h http.Handler, path string) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequestWithContext(context.Background(), http.MethodGet, path, nil))
	return rec
}

func TestHealthzReadyz(t *testing.T) {
	s := newTest()
	if rec := get(s.Handler(), "/healthz"); rec.Code != http.StatusOK {
		t.Fatalf("healthz = %d", rec.Code)
	}
	if rec := get(s.Handler(), "/readyz"); rec.Code != http.StatusOK {
		t.Fatalf("readyz empty = %d", rec.Code)
	}
	s.AddReadiness("db", func(context.Context) error { return errors.New("down") })
	rec := get(s.Handler(), "/readyz")
	if rec.Code != http.StatusServiceUnavailable || !strings.Contains(rec.Body.String(), "db") {
		t.Fatalf("readyz = %d %q", rec.Code, rec.Body.String())
	}
}

func TestMountedRouteAndMetrics(t *testing.T) {
	s := newTest()
	s.Router().Handle("/feeds/{feed}/ping", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("pong"))
	}))
	if rec := get(s.Handler(), "/feeds/a/ping"); rec.Code != http.StatusOK || rec.Body.String() != "pong" {
		t.Fatalf("mounted = %d %q", rec.Code, rec.Body.String())
	}
	body := get(s.MetricsHandler(), "/metrics").Body.String()
	if !strings.Contains(body, `yardlock_http_requests_total{method="GET",route="/feeds/{feed}/ping",status="200"} 1`) {
		t.Fatalf("metrics missing counter:\n%s", body)
	}
}

func TestPanicRecovered(t *testing.T) {
	s := newTest()
	s.Router().Handle("/boom", http.HandlerFunc(func(http.ResponseWriter, *http.Request) { panic("x") }))
	if rec := get(s.Handler(), "/boom"); rec.Code != http.StatusInternalServerError {
		t.Fatalf("panic = %d", rec.Code)
	}
}

func TestRunGracefulShutdown(t *testing.T) {
	s := newTest()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- s.Run(ctx) }()
	time.Sleep(100 * time.Millisecond)
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Run: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("shutdown did not return")
	}
}
