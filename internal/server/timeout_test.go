package server

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/BlackWebWolf/yardlock/internal/blob"
)

// throttled yields chunk bytes per read after sleeping every and, like an S3 body, fails once ctx is done.
type throttled struct {
	ctx   context.Context
	r     io.Reader
	chunk int
	every time.Duration
}

func (t *throttled) Read(p []byte) (int, error) {
	time.Sleep(t.every)
	if err := t.ctx.Err(); err != nil {
		return 0, err
	}
	return t.r.Read(p[:min(len(p), t.chunk)])
}

func timeoutServer(t *testing.T, timeout time.Duration, h http.HandlerFunc) *httptest.Server {
	t.Helper()
	s := New(Options{Logger: slog.New(slog.NewTextHandler(io.Discard, nil)), RequestTimeout: timeout})
	s.Router().Handle("/x", h)
	srv := httptest.NewServer(s.Handler())
	t.Cleanup(srv.Close)
	return srv
}

func TestBlobOutlivesRequestTimeoutWhileBytesFlow(t *testing.T) {
	data := bytes.Repeat([]byte("0123456789abcdef"), 64)
	srv := timeoutServer(t, 100*time.Millisecond, func(w http.ResponseWriter, r *http.Request) {
		tr := &throttled{ctx: r.Context(), r: bytes.NewReader(data), chunk: 64, every: 20 * time.Millisecond}
		blob.Serve(w, r, tr, int64(len(data)))
	})
	start := time.Now()
	resp, err := http.Get(srv.URL + "/x")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	got, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	if elapsed := time.Since(start); elapsed < 200*time.Millisecond {
		t.Fatalf("body took %s; the test must outlast the request timeout", elapsed)
	}
	if resp.StatusCode != http.StatusOK || !bytes.Equal(got, data) {
		t.Fatalf("status %d, %d of %d bytes", resp.StatusCode, len(got), len(data))
	}
}

func TestBlobCutWhenStalled(t *testing.T) {
	data := bytes.Repeat([]byte("x"), 4096)
	done := make(chan error, 1)
	srv := timeoutServer(t, 50*time.Millisecond, func(w http.ResponseWriter, r *http.Request) {
		stall := &stallAfter{r: bytes.NewReader(data), n: 1024, ctx: r.Context()}
		blob.Serve(w, r, stall, int64(len(data)))
		done <- context.Cause(r.Context())
	})
	resp, err := http.Get(srv.URL + "/x")
	if err != nil {
		t.Fatal(err)
	}
	got, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if len(got) >= len(data) {
		t.Fatalf("stalled body fully delivered")
	}
	select {
	case cause := <-done:
		if !errors.Is(cause, context.DeadlineExceeded) {
			t.Fatalf("cause = %v", cause)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("handler not cancelled")
	}
}

// stallAfter serves n bytes, then blocks until ctx is done.
type stallAfter struct {
	r   io.Reader
	n   int
	ctx context.Context
}

func (s *stallAfter) Read(p []byte) (int, error) {
	if s.n <= 0 {
		<-s.ctx.Done()
		return 0, s.ctx.Err()
	}
	n, err := s.r.Read(p[:min(len(p), s.n)])
	s.n -= n
	return n, err
}

func TestNonStreamingRequestTimesOut(t *testing.T) {
	srv := timeoutServer(t, 50*time.Millisecond, func(_ http.ResponseWriter, r *http.Request) {
		<-r.Context().Done()
	})
	resp, err := http.Get(srv.URL + "/x")
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusGatewayTimeout {
		t.Fatalf("status = %d", resp.StatusCode)
	}
}
