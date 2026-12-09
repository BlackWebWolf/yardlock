//go:build integration

package oci_test

import (
	"errors"
	"testing"

	"github.com/BlackWebWolf/yardlock/internal/core"
)

func TestDiscover(t *testing.T) {
	u := newUpEnv(t)
	v, err := u.ad.Discover(ctx, u.key("v1"))
	ok(t, err)
	if v.Name != u.fake.Digests["v1"].String() || v.State != core.StateDiscovered {
		t.Fatalf("discovered = %+v", v)
	}
	if _, err := u.ad.Discover(ctx, u.key("missing")); !errors.Is(err, core.ErrUpstream) {
		t.Fatalf("missing tag = %v", err)
	}
	other := core.VersionKey{Ref: core.PackageRef{Format: core.FormatOCI, Name: "registry.invalid/x/y"}, Version: "v1"}
	if _, err := u.ad.Discover(ctx, other); !errors.Is(err, core.ErrInvalid) {
		t.Fatalf("unlisted registry = %v", err)
	}
	if n := u.count("oci.fetched"); n != 0 {
		t.Fatalf("discover fetched an image (%d oci.fetched)", n)
	}
}
