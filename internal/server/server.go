// Package server wires the HTTP surface: router, middleware, probes, metrics, tracing.
package server

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"go.opentelemetry.io/contrib/instrumentation/net/http/otelhttp"

	"github.com/BlackWebWolf/yardlock/internal/auth"
	"github.com/BlackWebWolf/yardlock/internal/core"
	"github.com/BlackWebWolf/yardlock/internal/server/deadline"
)

// ReadinessCheck returns an error when a dependency is not ready.
type ReadinessCheck func(ctx context.Context) error

type Options struct {
	Addr        string
	MetricsAddr string
	// RequestTimeout bounds a request; blob downloads (deadline.Stream) instead fail after this long without progress.
	RequestTimeout  time.Duration
	ShutdownTimeout time.Duration
	Logger          *slog.Logger
	// Auth, when set, mounts the session routes (/auth/*, /api/v1/me).
	Auth *auth.Routes
	// Routes mounts the remaining routes (API, format adapters) after Auth.
	Routes func(r chi.Router)
	// Registry receives the HTTP metrics; nil = a new registry.
	Registry *prometheus.Registry
	// Metrics serves /metrics; nil = Registry alone.
	Metrics http.Handler
	// NotFound answers unmatched requests (the web UI's SPA fallback).
	NotFound http.Handler
}

type Server struct {
	opts     Options
	log      *slog.Logger
	router   chi.Router
	reg      *prometheus.Registry
	requests *prometheus.CounterVec
	duration *prometheus.HistogramVec
	checks   []namedCheck
}

type namedCheck struct {
	name string
	fn   ReadinessCheck
}

func New(opts Options) *Server {
	if opts.Logger == nil {
		opts.Logger = slog.Default()
	}
	if opts.RequestTimeout <= 0 {
		opts.RequestTimeout = 60 * time.Second
	}
	if opts.ShutdownTimeout <= 0 {
		opts.ShutdownTimeout = 30 * time.Second
	}
	s := &Server{opts: opts, log: opts.Logger, router: chi.NewRouter(), reg: opts.Registry}
	if s.reg == nil {
		s.reg = prometheus.NewRegistry()
	}
	s.requests = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "yardlock_http_requests_total", Help: "HTTP requests by method, route pattern and status.",
	}, []string{"method", "route", "status"})
	s.duration = prometheus.NewHistogramVec(prometheus.HistogramOpts{
		Name: "yardlock_http_request_duration_seconds", Help: "HTTP request duration by method and route pattern.",
		Buckets: prometheus.DefBuckets,
	}, []string{"method", "route"})
	s.reg.MustRegister(s.requests, s.duration)

	r := s.router
	r.Use(middleware.RequestID)
	r.Use(func(next http.Handler) http.Handler { return otelhttp.NewHandler(next, "yardlock") })
	r.Use(s.metrics, s.accessLog, s.recoverer, securityHeaders)
	r.Use(deadline.Middleware(opts.RequestTimeout))
	r.Get("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("ok\n"))
	})
	r.Get("/readyz", s.readyz)
	if opts.Auth != nil {
		opts.Auth.Mount(r)
	}
	if opts.Routes != nil {
		opts.Routes(r)
	}
	if opts.NotFound != nil {
		r.NotFound(opts.NotFound.ServeHTTP)
	}
	return s
}

// Router exposes the root router for mounting routes.
func (s *Server) Router() core.Router { return s.router }

// Handler returns the main HTTP handler.
func (s *Server) Handler() http.Handler { return s.router }

// MetricsHandler serves Prometheus metrics.
func (s *Server) MetricsHandler() http.Handler {
	if s.opts.Metrics != nil {
		return s.opts.Metrics
	}
	return promhttp.HandlerFor(s.reg, promhttp.HandlerOpts{})
}

// Registry allows other packages to register collectors.
func (s *Server) Registry() *prometheus.Registry { return s.reg }

// AddReadiness registers a readiness check; call before serving.
func (s *Server) AddReadiness(name string, fn ReadinessCheck) {
	s.checks = append(s.checks, namedCheck{name, fn})
}

func (s *Server) readyz(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	var failed []string
	for _, c := range s.checks {
		if err := c.fn(ctx); err != nil {
			s.log.WarnContext(ctx, "readiness check failed", "check", c.name, "err", err)
			failed = append(failed, c.name)
		}
	}
	if len(failed) > 0 {
		http.Error(w, "not ready: "+strings.Join(failed, ","), http.StatusServiceUnavailable)
		return
	}
	_, _ = w.Write([]byte("ok\n"))
}

func (s *Server) metrics(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ww := middleware.NewWrapResponseWriter(w, r.ProtoMajor)
		start := time.Now()
		next.ServeHTTP(ww, r)
		route := routePattern(r)
		s.requests.WithLabelValues(r.Method, route, fmt.Sprint(status(ww))).Inc()
		s.duration.WithLabelValues(r.Method, route).Observe(time.Since(start).Seconds())
	})
}

func (s *Server) accessLog(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ww := middleware.NewWrapResponseWriter(w, r.ProtoMajor)
		start := time.Now()
		next.ServeHTTP(ww, r)
		s.log.LogAttrs(r.Context(), slog.LevelInfo, "http request",
			slog.String("request_id", middleware.GetReqID(r.Context())),
			slog.String("method", r.Method),
			slog.String("path", r.URL.Path),
			slog.String("route", routePattern(r)),
			slog.Int("status", status(ww)),
			slog.Int("bytes", ww.BytesWritten()),
			slog.Duration("duration", time.Since(start)),
			slog.String("remote", r.RemoteAddr),
		)
	})
}

func (s *Server) recoverer(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if v := recover(); v != nil {
				if err, ok := v.(error); ok && errors.Is(err, http.ErrAbortHandler) {
					panic(v)
				}
				s.log.ErrorContext(r.Context(), "panic recovered", "panic", v,
					"request_id", middleware.GetReqID(r.Context()))
				http.Error(w, "internal server error", http.StatusInternalServerError)
			}
		}()
		next.ServeHTTP(w, r)
	})
}

// securityHeaders keeps the UI (approve/revoke/promote dialogs) out of frames on other sites.
func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Frame-Options", "DENY")
		h.Set("Content-Security-Policy", "frame-ancestors 'none'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "same-origin")
		next.ServeHTTP(w, r)
	})
}

func routePattern(r *http.Request) string {
	if rc := chi.RouteContext(r.Context()); rc != nil {
		if p := rc.RoutePattern(); p != "" {
			return p
		}
	}
	return "unmatched"
}

func status(ww middleware.WrapResponseWriter) int {
	if st := ww.Status(); st != 0 {
		return st
	}
	return http.StatusOK
}

// Run serves until ctx is cancelled or SIGINT/SIGTERM arrives, then shuts down gracefully.
func (s *Server) Run(ctx context.Context) error {
	ctx, stop := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
	defer stop()

	main := &http.Server{Addr: s.opts.Addr, Handler: s.router, ReadHeaderTimeout: 10 * time.Second}
	mux := http.NewServeMux()
	mux.Handle("/metrics", s.MetricsHandler())
	metrics := &http.Server{Addr: s.opts.MetricsAddr, Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	servers := []*http.Server{main, metrics}

	errc := make(chan error, len(servers))
	for _, srv := range servers {
		ln, err := (&net.ListenConfig{}).Listen(ctx, "tcp", srv.Addr)
		if err != nil {
			return fmt.Errorf("listen %s: %w", srv.Addr, err)
		}
		s.log.Info("listening", "addr", ln.Addr().String())
		go func() { errc <- srv.Serve(ln) }()
	}

	var runErr error
	select {
	case <-ctx.Done():
		s.log.Info("shutdown requested")
	case runErr = <-errc:
	}

	sctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), s.opts.ShutdownTimeout)
	defer cancel()
	for _, srv := range servers {
		if err := srv.Shutdown(sctx); err != nil {
			runErr = errors.Join(runErr, err)
		}
	}
	if errors.Is(runErr, http.ErrServerClosed) {
		runErr = nil
	}
	return runErr
}
