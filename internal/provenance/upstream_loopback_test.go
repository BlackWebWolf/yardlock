package provenance_test

import (
	"net/netip"

	"github.com/BlackWebWolf/yardlock/internal/upstreamhttp"
)

// httptest upstreams listen on loopback over plain http; allow them like an internal mirror.
func init() {
	upstreamhttp.SetDefault(upstreamhttp.Options{
		AllowCIDRs:     []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8"), netip.MustParsePrefix("::1/128")},
		AllowHTTPHosts: []string{"127.0.0.1", "localhost", "::1"},
	})
}
