// Package upstreamhttp builds the one hardened HTTP client used for every upstream fetch.
//
// Upstream metadata chooses download URLs and redirects, so the client refuses non-public
// addresses at dial time (after DNS resolution, so rebinding cannot help), requires HTTPS,
// re-validates every redirect, and bounds time and size.
package upstreamhttp

import (
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	DefaultConnectTimeout = 10 * time.Second
	DefaultTLSTimeout     = 10 * time.Second
	DefaultHeaderTimeout  = 30 * time.Second
	// DefaultTimeout bounds one whole request including the body; metadata callers add shorter contexts.
	DefaultTimeout      = 30 * time.Minute
	DefaultMaxRedirects = 5
	DefaultMaxBody      = int64(8 << 30)
	DefaultUserAgent    = "yardlock-upstream-fetcher"
)

var (
	ErrBlockedAddress = errors.New("upstream address is not allowed")
	ErrInsecureScheme = errors.New("upstream URL must use https")
	ErrTooLarge       = errors.New("upstream response exceeds size limit")
)

// Options configures a client; the zero value is the strict default.
type Options struct {
	ConnectTimeout time.Duration
	TLSTimeout     time.Duration
	HeaderTimeout  time.Duration
	Timeout        time.Duration
	MaxRedirects   int
	MaxBody        int64
	UserAgent      string

	// AllowCIDRs re-permit ranges that are otherwise refused, for internal mirrors.
	AllowCIDRs []netip.Prefix
	// DenyCIDRs add refused ranges, e.g. cluster service and pod CIDRs.
	DenyCIDRs []netip.Prefix
	// AllowHTTPHosts are host or host:port values that may be fetched over plain http.
	AllowHTTPHosts []string
	// UseEnvProxy honours HTTP(S)_PROXY; the proxy address itself must then pass the address check.
	UseEnvProxy bool

	// AllowLoopback and AllowHTTP are for tests only.
	AllowLoopback bool
	AllowHTTP     bool
}

var blocked = mustPrefixes(
	"0.0.0.0/8", "127.0.0.0/8", "169.254.0.0/16", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
	"100.64.0.0/10", "224.0.0.0/4", "240.0.0.0/4", "::/128", "::1/128", "fe80::/10", "fc00::/7", "ff00::/8",
)

func mustPrefixes(s ...string) []netip.Prefix {
	out := make([]netip.Prefix, len(s))
	for i, p := range s {
		out[i] = netip.MustParsePrefix(p)
	}
	return out
}

// ParseCIDRs parses CIDRs or single IPs.
func ParseCIDRs(list []string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, s := range list {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		if p, err := netip.ParsePrefix(s); err == nil {
			out = append(out, p)
			continue
		}
		a, err := netip.ParseAddr(s)
		if err != nil {
			return nil, fmt.Errorf("invalid CIDR or IP %q", s)
		}
		out = append(out, netip.PrefixFrom(a, a.BitLen()))
	}
	return out, nil
}

func contains(ps []netip.Prefix, a netip.Addr) bool {
	for _, p := range ps {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// checkAddr reports whether a dial to ip is permitted.
func (o Options) checkAddr(ip netip.Addr) error {
	ip = ip.Unmap().WithZone("")
	if contains(o.AllowCIDRs, ip) {
		return nil
	}
	if contains(o.DenyCIDRs, ip) {
		return fmt.Errorf("%w: %s", ErrBlockedAddress, ip)
	}
	if o.AllowLoopback && ip.IsLoopback() {
		return nil
	}
	if contains(blocked, ip) || !ip.IsGlobalUnicast() {
		return fmt.Errorf("%w: %s", ErrBlockedAddress, ip)
	}
	return nil
}

func (o Options) withDefaults() Options {
	if o.ConnectTimeout <= 0 {
		o.ConnectTimeout = DefaultConnectTimeout
	}
	if o.TLSTimeout <= 0 {
		o.TLSTimeout = DefaultTLSTimeout
	}
	if o.HeaderTimeout <= 0 {
		o.HeaderTimeout = DefaultHeaderTimeout
	}
	if o.Timeout <= 0 {
		o.Timeout = DefaultTimeout
	}
	if o.MaxRedirects <= 0 {
		o.MaxRedirects = DefaultMaxRedirects
	}
	if o.MaxBody <= 0 {
		o.MaxBody = DefaultMaxBody
	}
	if o.UserAgent == "" {
		o.UserAgent = DefaultUserAgent
	}
	return o
}

// NewTransport returns the guarded transport. It checks scheme, address, size and User-Agent per
// request, so redirects are covered even when the caller wraps it in its own http.Client.
func NewTransport(o Options) http.RoundTripper {
	o = o.withDefaults()
	d := &net.Dialer{
		Timeout: o.ConnectTimeout,
		Control: func(_, address string, _ syscall.RawConn) error {
			ap, err := netip.ParseAddrPort(address)
			if err != nil {
				return fmt.Errorf("%w: %q", ErrBlockedAddress, address)
			}
			return o.checkAddr(ap.Addr())
		},
	}
	t := &http.Transport{
		DialContext:           d.DialContext,
		TLSHandshakeTimeout:   o.TLSTimeout,
		ResponseHeaderTimeout: o.HeaderTimeout,
		ExpectContinueTimeout: time.Second,
		IdleConnTimeout:       90 * time.Second,
		MaxIdleConnsPerHost:   8,
		ForceAttemptHTTP2:     true,
	}
	if o.UseEnvProxy {
		t.Proxy = http.ProxyFromEnvironment
	}
	return &guard{base: t, o: o}
}

type guard struct {
	base http.RoundTripper
	o    Options
}

func (g *guard) RoundTrip(req *http.Request) (*http.Response, error) {
	if err := g.o.checkScheme(req.URL); err != nil {
		return nil, err
	}
	if req.Header.Get("User-Agent") == "" {
		req = req.Clone(req.Context())
		req.Header.Set("User-Agent", g.o.UserAgent)
	}
	resp, err := g.base.RoundTrip(req)
	if err != nil {
		return nil, err
	}
	if resp.ContentLength > g.o.MaxBody {
		_ = resp.Body.Close()
		return nil, fmt.Errorf("%w: %d bytes", ErrTooLarge, resp.ContentLength)
	}
	resp.Body = &limitedBody{rc: resp.Body, left: g.o.MaxBody}
	return resp, nil
}

func (o Options) checkScheme(u *url.URL) error {
	switch u.Scheme {
	case "https":
		return nil
	case "http":
		if o.AllowHTTP || hostListed(o.AllowHTTPHosts, u) {
			return nil
		}
	}
	return fmt.Errorf("%w: %s://%s", ErrInsecureScheme, u.Scheme, u.Host)
}

func hostListed(list []string, u *url.URL) bool {
	for _, h := range list {
		if strings.EqualFold(h, u.Host) || strings.EqualFold(h, u.Hostname()) {
			return true
		}
	}
	return false
}

type limitedBody struct {
	rc   io.ReadCloser
	left int64
}

func (b *limitedBody) Read(p []byte) (int, error) {
	if b.left < 0 {
		return 0, ErrTooLarge
	}
	if int64(len(p)) > b.left+1 {
		p = p[:b.left+1]
	}
	n, err := b.rc.Read(p)
	b.left -= int64(n)
	if b.left < 0 {
		return n, ErrTooLarge
	}
	return n, err
}

func (b *limitedBody) Close() error { return b.rc.Close() }

// CheckRedirect caps redirects and forbids https to http downgrades. The transport validates
// scheme and address of every target again.
func CheckRedirect(maxRedirects int) func(*http.Request, []*http.Request) error {
	if maxRedirects <= 0 {
		maxRedirects = DefaultMaxRedirects
	}
	return func(req *http.Request, via []*http.Request) error {
		if len(via) > maxRedirects {
			return fmt.Errorf("stopped after %d redirects", maxRedirects)
		}
		if len(via) > 0 && via[len(via)-1].URL.Scheme == "https" && req.URL.Scheme != "https" {
			return fmt.Errorf("%w: redirect downgrade to %s", ErrInsecureScheme, req.URL.Scheme)
		}
		return nil
	}
}

// New returns a client with the guarded transport, overall timeout and redirect policy.
func New(o Options) *http.Client {
	o = o.withDefaults()
	return &http.Client{Transport: NewTransport(o), Timeout: o.Timeout, CheckRedirect: CheckRedirect(o.MaxRedirects)}
}

var (
	defMu     sync.RWMutex
	defOpts   Options
	testLocal bool
)

// SetDefault sets the options used by Default and DefaultTransport; call it once at startup, before clients are built.
func SetDefault(o Options) {
	defMu.Lock()
	defer defMu.Unlock()
	defOpts = o
}

// AllowLoopbackForTests lets Default clients reach httptest servers (loopback, plain http). Tests only.
func AllowLoopbackForTests() {
	defMu.Lock()
	defer defMu.Unlock()
	testLocal = true
}

func current() Options {
	defMu.RLock()
	defer defMu.RUnlock()
	o := defOpts
	if testLocal {
		o.AllowLoopback, o.AllowHTTP = true, true
	}
	return o
}

// Default returns a new client built from the process-wide options.
func Default() *http.Client { return New(current()) }

// DefaultTransport returns a new guarded transport built from the process-wide options.
func DefaultTransport() http.RoundTripper { return NewTransport(current()) }
