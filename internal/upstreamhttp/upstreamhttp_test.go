package upstreamhttp_test

import (
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/BlackWebWolf/yardlock/internal/upstreamhttp"
)

var (
	loopback   = []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8"), netip.MustParsePrefix("::1/128")}
	localHosts = []string{"127.0.0.1", "localhost", "::1"}
)

func get(t *testing.T, c *http.Client, u string) (string, error) {
	t.Helper()
	resp, err := c.Get(u)
	if err != nil {
		return "", err
	}
	defer func() { _ = resp.Body.Close() }()
	b, err := io.ReadAll(resp.Body)
	return string(b), err
}

func TestRedirectToMetadataAddressRefused(t *testing.T) {
	hosts := append([]string{"169.254.169.254"}, localHosts...)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://169.254.169.254/latest/meta-data/", http.StatusFound)
	}))
	defer srv.Close()
	c := upstreamhttp.New(upstreamhttp.Options{AllowCIDRs: loopback, AllowHTTPHosts: hosts})
	_, err := get(t, c, srv.URL)
	if !errors.Is(err, upstreamhttp.ErrBlockedAddress) {
		t.Fatalf("err = %v, want ErrBlockedAddress", err)
	}
}

func TestNameResolvingToLoopbackRefused(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "secret") }))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	addrs, err := net.LookupHost("localhost")
	if err != nil || len(addrs) == 0 {
		t.Skip("localhost does not resolve")
	}
	c := upstreamhttp.New(upstreamhttp.Options{AllowHTTPHosts: localHosts})
	_, err = get(t, c, "http://localhost:"+u.Port()+"/")
	if !errors.Is(err, upstreamhttp.ErrBlockedAddress) {
		t.Fatalf("err = %v, want ErrBlockedAddress", err)
	}
}

func TestPlainHTTPRefusedUnlessListed(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "mirror") }))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	allow := []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}
	if _, err := get(t, upstreamhttp.New(upstreamhttp.Options{AllowCIDRs: allow}), srv.URL); !errors.Is(err, upstreamhttp.ErrInsecureScheme) {
		t.Fatalf("err = %v, want ErrInsecureScheme", err)
	}
	c := upstreamhttp.New(upstreamhttp.Options{AllowCIDRs: allow, AllowHTTPHosts: []string{u.Host}})
	body, err := get(t, c, srv.URL)
	if err != nil || body != "mirror" {
		t.Fatalf("allow-listed mirror: %q, %v", body, err)
	}
}

func TestAllowListPermitsInternalMirror(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "ok") }))
	defer srv.Close()
	// Without the allow-list the loopback mirror is refused, with it the request reaches TLS (cert is untrusted).
	_, err := get(t, upstreamhttp.New(upstreamhttp.Options{}), srv.URL)
	if !errors.Is(err, upstreamhttp.ErrBlockedAddress) {
		t.Fatalf("err = %v, want ErrBlockedAddress", err)
	}
	_, err = get(t, upstreamhttp.New(upstreamhttp.Options{AllowCIDRs: []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}}), srv.URL)
	if errors.Is(err, upstreamhttp.ErrBlockedAddress) || err == nil {
		t.Fatalf("err = %v, want a TLS verification error (address allowed)", err)
	}
}

func TestBlockedRanges(t *testing.T) {
	for _, a := range []string{
		"127.0.0.1", "::1", "169.254.169.254", "fe80::1", "10.1.2.3", "172.16.0.1", "192.168.1.1", "fd00:ec2::254",
		"100.64.0.1", "224.0.0.1", "0.0.0.0", "::", "::ffff:127.0.0.1", "0.1.2.3",
	} {
		srv := "http://[" + a + "]:1/"
		if strings.Contains(a, ".") && !strings.Contains(a, ":") {
			srv = "http://" + a + ":1/"
		}
		c := upstreamhttp.New(upstreamhttp.Options{AllowHTTPHosts: []string{"::1", "fe80::1", "169.254.169.254", "10.1.2.3", "172.16.0.1", "192.168.1.1", "fd00:ec2::254", "100.64.0.1", "224.0.0.1", "0.0.0.0", "::", "0.1.2.3", "127.0.0.1", "::ffff:127.0.0.1"}, ConnectTimeout: time.Second})
		if _, err := get(t, c, srv); !errors.Is(err, upstreamhttp.ErrBlockedAddress) {
			t.Errorf("%s: err = %v, want ErrBlockedAddress", a, err)
		}
	}
}

func TestDenyCIDRsExtendsDefaults(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer srv.Close()
	c := upstreamhttp.New(upstreamhttp.Options{AllowCIDRs: loopback, AllowHTTPHosts: localHosts, DenyCIDRs: []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}})
	if _, err := get(t, c, srv.URL); !errors.Is(err, upstreamhttp.ErrBlockedAddress) {
		t.Fatalf("err = %v, want ErrBlockedAddress", err)
	}
}

func TestSlowlorisHeadersTimeOut(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = conn.Close() }()
				for _, b := range []byte("HTTP/1.1 200 OK\r\nX-A: ") {
					if _, err := conn.Write([]byte{b}); err != nil {
						return
					}
					time.Sleep(100 * time.Millisecond)
				}
			}()
		}
	}()
	c := upstreamhttp.New(upstreamhttp.Options{AllowCIDRs: loopback, AllowHTTPHosts: localHosts, HeaderTimeout: 300 * time.Millisecond})
	start := time.Now()
	_, err = get(t, c, "http://"+ln.Addr().String()+"/")
	if err == nil {
		t.Fatal("slow response header did not time out")
	}
	if time.Since(start) > 5*time.Second {
		t.Fatalf("took %s", time.Since(start))
	}
}

func TestSlowBodyHitsOverallTimeout(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		for range 100 {
			_, _ = io.WriteString(w, "x")
			w.(http.Flusher).Flush()
			select {
			case <-r.Context().Done():
				return
			case <-time.After(100 * time.Millisecond):
			}
		}
	}))
	defer srv.Close()
	c := upstreamhttp.New(upstreamhttp.Options{AllowCIDRs: loopback, AllowHTTPHosts: localHosts, Timeout: 400 * time.Millisecond})
	if _, err := get(t, c, srv.URL); err == nil {
		t.Fatal("trickled body did not time out")
	}
}

func TestRedirectLimitAndDowngrade(t *testing.T) {
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, srv.URL+r.URL.Path+"x", http.StatusFound)
	}))
	defer srv.Close()
	c := upstreamhttp.New(upstreamhttp.Options{AllowCIDRs: loopback, AllowHTTPHosts: localHosts, MaxRedirects: 3})
	if _, err := get(t, c, srv.URL+"/"); err == nil || !strings.Contains(err.Error(), "redirects") {
		t.Fatalf("err = %v, want redirect limit", err)
	}

	from, _ := http.NewRequest(http.MethodGet, "https://a.example/", nil)
	to, _ := http.NewRequest(http.MethodGet, "http://b.example/", nil)
	if err := upstreamhttp.CheckRedirect(5)(to, []*http.Request{from}); !errors.Is(err, upstreamhttp.ErrInsecureScheme) {
		t.Fatalf("downgrade err = %v", err)
	}
}

func TestBodySizeLimit(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Transfer-Encoding", "chunked")
		_, _ = io.WriteString(w, strings.Repeat("a", 1000))
	}))
	defer srv.Close()
	c := upstreamhttp.New(upstreamhttp.Options{AllowCIDRs: loopback, AllowHTTPHosts: localHosts, MaxBody: 100})
	if _, err := get(t, c, srv.URL); !errors.Is(err, upstreamhttp.ErrTooLarge) {
		t.Fatalf("err = %v, want ErrTooLarge", err)
	}
}

func TestUserAgentIsGeneric(t *testing.T) {
	var ua string
	srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { ua = r.UserAgent() }))
	defer srv.Close()
	c := upstreamhttp.New(upstreamhttp.Options{AllowCIDRs: loopback, AllowHTTPHosts: localHosts})
	if _, err := get(t, c, srv.URL); err != nil {
		t.Fatal(err)
	}
	if ua != upstreamhttp.DefaultUserAgent {
		t.Fatalf("User-Agent = %q", ua)
	}
}

func TestParseCIDRs(t *testing.T) {
	ps, err := upstreamhttp.ParseCIDRs([]string{" 10.0.0.0/8 ", "192.168.1.5", ""})
	if err != nil || len(ps) != 2 || ps[1].Bits() != 32 {
		t.Fatalf("%v %v", ps, err)
	}
	if _, err := upstreamhttp.ParseCIDRs([]string{"nope"}); err == nil {
		t.Fatal("want error")
	}
}
