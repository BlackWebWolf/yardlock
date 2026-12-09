//go:build integration

package terraform_test

import (
	"errors"
	"testing"
	"time"

	"github.com/BlackWebWolf/yardlock/internal/core"
	"github.com/BlackWebWolf/yardlock/internal/formats/terraform"
	"github.com/BlackWebWolf/yardlock/internal/formats/terraform/upstream"
	"github.com/BlackWebWolf/yardlock/internal/testutil/fakeupstream"
)

func TestDiscover(t *testing.T) {
	f := newFixture(t)
	up := fakeupstream.NewTerraform(t)
	a := terraform.New(terraform.Config{Upstream: upstream.New(up.URL, upstream.NewMemoryKeyStore())},
		core.AdapterDeps{Catalog: f.cat, Blobs: f.blobs, Now: func() time.Time { return f.now }})
	ref := core.PackageRef{Format: core.FormatTerraform, Name: fakeupstream.TerraformNamespace + "/" + fakeupstream.TerraformType}

	v, err := a.Discover(ctx, core.VersionKey{Ref: ref, Version: "1.0.0"})
	check(t, err)
	if v.State != core.StateDiscovered || v.Name != "1.0.0" || v.Digest != "" {
		t.Fatalf("discovered = %+v", v)
	}
	if files, err := f.cat.ListFiles(ctx, v.ID); err != nil || len(files) != 0 {
		t.Fatalf("discover fetched files: %v %v", files, err)
	}
	if _, err := a.Discover(ctx, core.VersionKey{Ref: ref, Version: "9.9.9"}); !errors.Is(err, core.ErrNotFound) {
		t.Fatalf("unpublished = %v", err)
	}
	if _, err := a.Discover(ctx, core.VersionKey{Ref: core.PackageRef{Format: core.FormatTerraform, Name: "a/b/c"}, Version: "1.0.0"}); !errors.Is(err, core.ErrInvalid) {
		t.Fatalf("bad name = %v", err)
	}
}
