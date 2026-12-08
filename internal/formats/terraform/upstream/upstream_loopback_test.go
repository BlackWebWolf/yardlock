package upstream_test

import "github.com/BlackWebWolf/yardlock/internal/upstreamhttp"

// httptest upstreams listen on loopback over plain http.
func init() { upstreamhttp.AllowLoopbackForTests() }
