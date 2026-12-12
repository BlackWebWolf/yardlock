// Package deadline bounds request time: a total deadline by default, an idle deadline once a handler streams.
package deadline

import (
	"context"
	"errors"
	"net/http"
	"sync"
	"time"
)

type ctxKey struct{}

type control struct {
	mu        sync.Mutex
	timer     *time.Timer
	d         time.Duration
	streaming bool
}

func (c *control) touch() {
	c.mu.Lock()
	if c.streaming {
		c.timer.Reset(c.d)
	}
	c.mu.Unlock()
}

// Middleware cancels the request context d after the request starts and answers 504 if nothing was written.
// After Stream it cancels only when no response bytes were written for d.
func Middleware(d time.Duration) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			ctx, cancel := context.WithCancelCause(r.Context())
			defer cancel(nil)
			c := &control{d: d}
			c.timer = time.AfterFunc(d, func() { cancel(context.DeadlineExceeded) })
			defer c.timer.Stop()
			tw := &writer{ResponseWriter: w, c: c}
			next.ServeHTTP(tw, r.WithContext(context.WithValue(ctx, ctxKey{}, c)))
			if !tw.wrote && errors.Is(context.Cause(ctx), context.DeadlineExceeded) {
				w.WriteHeader(http.StatusGatewayTimeout)
			}
		})
	}
}

// Stream switches the request to the idle deadline; call it before writing a large body.
func Stream(ctx context.Context) {
	c, ok := ctx.Value(ctxKey{}).(*control)
	if !ok {
		return
	}
	c.mu.Lock()
	c.streaming = true
	c.timer.Reset(c.d)
	c.mu.Unlock()
}

type writer struct {
	http.ResponseWriter
	c     *control
	wrote bool
}

func (w *writer) WriteHeader(code int) {
	w.wrote = true
	w.ResponseWriter.WriteHeader(code)
}

func (w *writer) Write(b []byte) (int, error) {
	w.wrote = true
	n, err := w.ResponseWriter.Write(b)
	w.c.touch()
	return n, err
}

func (w *writer) Flush() {
	if f, ok := w.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func (w *writer) Unwrap() http.ResponseWriter { return w.ResponseWriter }
