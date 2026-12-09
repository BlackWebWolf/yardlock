package oci

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/google/go-containerregistry/pkg/authn"
	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/v1/remote/transport"
	"github.com/prometheus/client_golang/prometheus"

	"github.com/BlackWebWolf/yardlock/internal/pinning"
	"github.com/BlackWebWolf/yardlock/internal/upstreamhttp"
)

const (
	defaultMaxImage    = int64(16 << 30)
	defaultConcurrency = 4
	defaultRetries     = 5
	defaultMaxBackoff  = time.Minute
)

// UpstreamConfig configures pulling from upstream registries.
type UpstreamConfig struct {
	// Keychain resolves per-registry credentials; nil = EnvKeychain on the process environment.
	Keychain authn.Keychain
	// Transport is the base round tripper; nil = http.DefaultTransport.
	Transport http.RoundTripper
	// Endpoints maps a logical registry host (as in package names) to the host actually dialled.
	// Every key is also an allowed registry (an identity entry "host=host" admits a private registry).
	Endpoints map[string]string
	// Registries are the registry hosts FetchUpstream may pull from besides the Endpoints keys;
	// nil = DefaultRegistries. Image names are client input, so any other host is refused.
	Registries []string
	// Platforms is an allow-list of "os/arch[/variant]" for image indexes; empty = every manifest.
	Platforms []string
	// MaxBlobSize caps one blob (default pinning.DefaultMaxSize); MaxImageSize caps the sum of
	// all distinct blobs of one fetch (default 16 GiB).
	MaxBlobSize, MaxImageSize int64
	// Concurrency bounds simultaneous blob downloads per fetch (default 4).
	Concurrency int
	// MaxRetries bounds 429/503 retries per request; a Retry-After above MaxBackoff fails the request.
	MaxRetries int
	MaxBackoff time.Duration
	Sleep      func(ctx context.Context, d time.Duration) error
	Registerer prometheus.Registerer
}

// Upstream holds the authenticated, rate-limit-aware HTTP stack for upstream registries.
type Upstream struct {
	cfg       UpstreamConfig
	reverse   map[string]string
	limited   http.RoundTripper
	remaining *prometheus.GaugeVec
	moved     prometheus.Counter
	mu        sync.Mutex
	scoped    map[string]http.RoundTripper
}

func NewUpstream(cfg UpstreamConfig) (*Upstream, error) {
	if cfg.Keychain == nil {
		cfg.Keychain = EnvKeychain{}
	}
	if cfg.Transport == nil {
		cfg.Transport = upstreamhttp.DefaultTransport()
	}
	if cfg.MaxBlobSize <= 0 {
		cfg.MaxBlobSize = pinning.DefaultMaxSize
	}
	if cfg.MaxImageSize <= 0 {
		cfg.MaxImageSize = defaultMaxImage
	}
	if cfg.Concurrency <= 0 {
		cfg.Concurrency = defaultConcurrency
	}
	if cfg.MaxRetries <= 0 {
		cfg.MaxRetries = defaultRetries
	}
	if cfg.MaxBackoff <= 0 {
		cfg.MaxBackoff = defaultMaxBackoff
	}
	if cfg.Sleep == nil {
		cfg.Sleep = sleepCtx
	}
	u := &Upstream{cfg: cfg, reverse: map[string]string{}, scoped: map[string]http.RoundTripper{},
		remaining: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name: "yardlock_upstream_ratelimit_remaining",
			Help: "Pulls left in the upstream registry's rate-limit window, from the ratelimit-remaining header.",
		}, []string{"registry"}),
		moved: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "yardlock_oci_tag_moved_total",
			Help: "Upstream tags observed pointing at a different digest than before.",
		}),
	}
	for logical, endpoint := range cfg.Endpoints {
		u.reverse[endpoint] = logical
	}
	u.limited = &limitRT{u: u}
	if cfg.Registerer != nil {
		for _, c := range []prometheus.Collector{u.remaining, u.moved} {
			if err := cfg.Registerer.Register(c); err != nil {
				return nil, err
			}
		}
	}
	return u, nil
}

// Client authenticates registry API requests per repository; hand it to pinning.Config.HTTP.
func (u *Upstream) Client() *http.Client {
	return &http.Client{Transport: &authRT{u: u}, Timeout: upstreamhttp.DefaultTimeout, CheckRedirect: upstreamhttp.CheckRedirect(upstreamhttp.DefaultMaxRedirects)}
}

// DefaultRegistries are the public registries allowed without configuration.
var DefaultRegistries = []string{defaultRegistry, "ghcr.io", "quay.io", "registry.k8s.io", "gcr.io", "public.ecr.aws", "mcr.microsoft.com"}

// allowedRegistry keeps client-chosen image names from steering upstream requests (and the
// per-host credentials of EnvKeychain) to arbitrary or internal hosts.
func (u *Upstream) allowedRegistry(host string) bool {
	if _, ok := u.cfg.Endpoints[host]; ok {
		return true
	}
	regs := u.cfg.Registries
	if regs == nil {
		regs = DefaultRegistries
	}
	return slices.Contains(regs, host)
}

func (u *Upstream) endpoint(host string) string {
	if e, ok := u.cfg.Endpoints[host]; ok {
		return e
	}
	return host
}

// logical maps a dialled host back to the name used in config and metrics.
func (u *Upstream) logical(host string) string {
	if l, ok := u.reverse[host]; ok {
		return l
	}
	switch host {
	case "index.docker.io", "registry-1.docker.io":
		return defaultRegistry
	}
	return host
}

type resource string

func (r resource) String() string      { return string(r) }
func (r resource) RegistryStr() string { return string(r) }

func (u *Upstream) auth(host string) (authn.Authenticator, error) {
	return u.cfg.Keychain.Resolve(resource(u.logical(host)))
}

func (u *Upstream) allowed(osName, arch, variant string) bool {
	if len(u.cfg.Platforms) == 0 {
		return true
	}
	p := osName + "/" + arch
	for _, a := range u.cfg.Platforms {
		if a == p || (variant != "" && a == p+"/"+variant) {
			return true
		}
	}
	return false
}

func sleepCtx(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

var repoPathRe = regexp.MustCompile(`^/v2/(.+)/(?:blobs|manifests)/[^/]+$`)

type authRT struct{ u *Upstream }

func (a *authRT) RoundTrip(req *http.Request) (*http.Response, error) {
	m := repoPathRe.FindStringSubmatch(req.URL.Path)
	if m == nil {
		return a.u.limited.RoundTrip(req)
	}
	rt, err := a.u.scopedTransport(req.Context(), req.URL.Scheme, req.URL.Host, m[1])
	if err != nil {
		return nil, err
	}
	return rt.RoundTrip(req)
}

func (u *Upstream) scopedTransport(ctx context.Context, scheme, host, repo string) (http.RoundTripper, error) {
	key := host + "/" + repo
	u.mu.Lock()
	defer u.mu.Unlock()
	if rt, ok := u.scoped[key]; ok {
		return rt, nil
	}
	var opts []name.Option
	if scheme == "http" {
		opts = append(opts, name.Insecure)
	}
	reg, err := name.NewRegistry(host, opts...)
	if err != nil {
		return nil, err
	}
	au, err := u.auth(host)
	if err != nil {
		return nil, err
	}
	rt, err := transport.NewWithContext(context.WithoutCancel(ctx), reg, au, u.limited, []string{"repository:" + repo + ":pull"})
	if err != nil {
		return nil, err
	}
	u.scoped[key] = rt
	return rt, nil
}

// limitRT records rate-limit headers and retries 429/503 honouring Retry-After.
type limitRT struct{ u *Upstream }

func (l *limitRT) RoundTrip(req *http.Request) (*http.Response, error) {
	u := l.u
	retryable := req.Body == nil || req.Body == http.NoBody
	for attempt := 0; ; attempt++ {
		resp, err := u.cfg.Transport.RoundTrip(req)
		if err != nil {
			return nil, err
		}
		if v, ok := parseRemaining(resp.Header.Get("ratelimit-remaining")); ok {
			u.remaining.WithLabelValues(u.logical(req.URL.Host)).Set(v)
		}
		if !retryable || attempt >= u.cfg.MaxRetries {
			return resp, nil
		}
		wait, ok := retryAfter(resp, attempt)
		if !ok || wait > u.cfg.MaxBackoff {
			return resp, nil
		}
		_ = resp.Body.Close()
		if err := u.cfg.Sleep(req.Context(), wait); err != nil {
			return nil, err
		}
	}
}

func retryAfter(resp *http.Response, attempt int) (time.Duration, bool) {
	if resp.StatusCode != http.StatusTooManyRequests && resp.StatusCode != http.StatusServiceUnavailable {
		return 0, false
	}
	if h := resp.Header.Get("Retry-After"); h != "" {
		if s, err := strconv.Atoi(strings.TrimSpace(h)); err == nil && s >= 0 {
			return time.Duration(s) * time.Second, true
		}
		if t, err := http.ParseTime(h); err == nil {
			return max(0, time.Until(t)), true
		}
	}
	if resp.StatusCode == http.StatusTooManyRequests {
		return time.Second << min(attempt, 6), true
	}
	return 0, false
}

// parseRemaining reads Docker Hub's "100;w=21600" form as well as a bare number.
func parseRemaining(h string) (float64, bool) {
	n, _, _ := strings.Cut(h, ";")
	v, err := strconv.ParseFloat(strings.TrimSpace(n), 64)
	return v, err == nil
}

// EnvKeychain reads credentials from YARDLOCK_OCI_<HOST>_USERNAME and _PASSWORD, where HOST is the
// upper-cased registry host with non-alphanumerics as "_" (DOCKER_IO, GHCR_IO, QUAY_IO). A
// <VAR>_FILE variable names a secret file instead. Unset = anonymous.
type EnvKeychain struct {
	Getenv   func(string) string
	ReadFile func(string) ([]byte, error)
}

var nonAlnum = regexp.MustCompile(`[^A-Za-z0-9]`)

func (k EnvKeychain) Resolve(r authn.Resource) (authn.Authenticator, error) {
	host := r.RegistryStr()
	if host == "index.docker.io" || host == "registry-1.docker.io" {
		host = defaultRegistry
	}
	prefix := "YARDLOCK_OCI_" + strings.ToUpper(nonAlnum.ReplaceAllString(host, "_")) + "_"
	user, err := k.value(prefix + "USERNAME")
	if err != nil {
		return nil, err
	}
	pass, err := k.value(prefix + "PASSWORD")
	if err != nil {
		return nil, err
	}
	if user == "" && pass == "" {
		return authn.Anonymous, nil
	}
	if user == "" || pass == "" {
		return nil, fmt.Errorf("%sUSERNAME and %sPASSWORD must both be set", prefix, prefix)
	}
	return &authn.Basic{Username: user, Password: pass}, nil
}

func (k EnvKeychain) value(key string) (string, error) {
	get, read := k.Getenv, k.ReadFile
	if get == nil {
		get = os.Getenv
	}
	if read == nil {
		read = os.ReadFile
	}
	if v := get(key); v != "" {
		return v, nil
	}
	if path := get(key + "_FILE"); path != "" {
		b, err := read(path)
		if err != nil {
			var pe *os.PathError
			if errors.As(err, &pe) {
				err = pe.Err
			}
			return "", fmt.Errorf("read %s_FILE: %w", key, err)
		}
		return strings.TrimSpace(string(b)), nil
	}
	return "", nil
}
