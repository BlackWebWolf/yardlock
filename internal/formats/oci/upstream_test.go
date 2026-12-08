package oci

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/go-containerregistry/pkg/authn"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"
)

func TestEnvKeychain(t *testing.T) {
	env := map[string]string{
		"YARDLOCK_OCI_GHCR_IO_USERNAME":      "bot",
		"YARDLOCK_OCI_GHCR_IO_PASSWORD_FILE": "/secrets/ghcr",
		"YARDLOCK_OCI_DOCKER_IO_USERNAME":    "hub",
		"YARDLOCK_OCI_DOCKER_IO_PASSWORD":    "pw",
		"YARDLOCK_OCI_QUAY_IO_USERNAME":      "only-user",
	}
	k := EnvKeychain{
		Getenv:   func(s string) string { return env[s] },
		ReadFile: func(string) ([]byte, error) { return []byte("s3cret\n"), nil },
	}
	cfg := func(host string) *authn.AuthConfig {
		a, err := k.Resolve(resource(host))
		if err != nil {
			t.Fatal(err)
		}
		c, err := authn.Authorization(context.Background(), a)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	if c := cfg("ghcr.io"); c.Username != "bot" || c.Password != "s3cret" {
		t.Fatalf("ghcr = %+v", c)
	}
	if c := cfg("index.docker.io"); c.Username != "hub" || c.Password != "pw" {
		t.Fatalf("docker = %+v", c)
	}
	if c := cfg("registry.example.com"); c.Username != "" || c.Password != "" {
		t.Fatalf("anonymous = %+v", c)
	}
	_, err := k.Resolve(resource("quay.io"))
	if err == nil || strings.Contains(err.Error(), "only-user") {
		t.Fatalf("half-configured quay: %v", err)
	}
}

func TestParseRemaining(t *testing.T) {
	for in, want := range map[string]float64{"97;w=21600": 97, " 5 ": 5, "0": 0} {
		if got, ok := parseRemaining(in); !ok || got != want {
			t.Errorf("parseRemaining(%q) = %v %v", in, got, ok)
		}
	}
	if _, ok := parseRemaining(""); ok {
		t.Error("empty header parsed")
	}
}

func TestLimitRetriesOn429(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("ratelimit-remaining", "42;w=21600")
		if calls.Add(1) <= 2 {
			w.Header().Set("Retry-After", "7")
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		_, _ = io.WriteString(w, "ok")
	}))
	defer srv.Close()
	var slept []time.Duration
	reg := prometheus.NewRegistry()
	u, err := NewUpstream(UpstreamConfig{Registerer: reg, Sleep: func(_ context.Context, d time.Duration) error {
		slept = append(slept, d)
		return nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	resp, err := (&http.Client{Transport: u.limited}).Get(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(resp.Body)
	if string(body) != "ok" || len(slept) != 2 || slept[0] != 7*time.Second {
		t.Fatalf("body %q slept %v", body, slept)
	}
	host := strings.TrimPrefix(srv.URL, "http://")
	if v := testutil.ToFloat64(u.remaining.WithLabelValues(host)); v != 42 {
		t.Fatalf("remaining = %v", v)
	}
}

func TestLimitGivesUpOnLongRetryAfter(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Retry-After", "3600")
		w.WriteHeader(http.StatusTooManyRequests)
	}))
	defer srv.Close()
	u, err := NewUpstream(UpstreamConfig{Sleep: func(context.Context, time.Duration) error { t.Fatal("slept"); return nil }})
	if err != nil {
		t.Fatal(err)
	}
	resp, err := (&http.Client{Transport: u.limited}).Get(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("status %d", resp.StatusCode)
	}
}

func TestPlatformAllowList(t *testing.T) {
	u, err := NewUpstream(UpstreamConfig{Platforms: []string{"linux/amd64", "linux/arm/v7"}})
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		os, arch, variant string
		want              bool
	}{
		{"linux", "amd64", "", true}, {"linux", "arm64", "", false}, {"linux", "arm", "v7", true}, {"linux", "arm", "v6", false},
	} {
		if got := u.allowed(c.os, c.arch, c.variant); got != c.want {
			t.Errorf("%+v = %v", c, got)
		}
	}
}
