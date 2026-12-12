package integrity

import (
	"bytes"
	"context"
	"net/http"
	"testing"

	"github.com/BlackWebWolf/yardlock/internal/core"
	"github.com/BlackWebWolf/yardlock/internal/formats/gomod"
	"github.com/BlackWebWolf/yardlock/internal/testutil/fakeupstream"
)

type goSource struct {
	fakeSource
	m *GoMaterial
}

func (s goSource) Go(context.Context, core.Version) (GoMaterial, error) {
	if s.m == nil {
		return GoMaterial{}, core.ErrNotFound
	}
	return *s.m, nil
}

func TestGo(t *testing.T) {
	const mod, ver = "example.com/lib", "v1.0.0"
	g := fakeupstream.NewGoProxy(t, fakeupstream.GoModule{Path: mod, Version: ver,
		Files: map[string]string{"go.mod": "module example.com/lib\n", "lib.go": "package lib\n"}})
	db, err := gomod.ParseSumDB(g.SumDBValue(), http.DefaultClient, nil)
	if err != nil {
		t.Fatal(err)
	}
	_, _, lookup, err := db.Lookup(context.Background(), mod, ver)
	if err != nil {
		t.Fatal(err)
	}
	files := map[string][]byte{ver + ".zip": g.Zip(mod, ver), ver + ".mod": g.Mod(mod, ver), ver + ".info": []byte(`{"Version":"v1.0.0"}`)}
	newFx := func() *fixture {
		fx := newFixture(t, core.PackageRef{Format: core.FormatGo, Name: mod}, ver, files, nil)
		fx.pin(ver + ".zip")
		return fx
	}
	m := func() *GoMaterial {
		return &GoMaterial{Lookup: bytes.Clone(lookup), LookupDigest: core.Digest("sha256:" + sha256hex(lookup)), Key: db.Key}
	}

	t.Run("pass", func(t *testing.T) {
		want(t, scan(t, newFx(), goSource{m: m()}), core.VerdictPass, "")
	})
	t.Run("zip differs from the checksum database", func(t *testing.T) {
		other := fakeupstream.NewGoProxy(t, fakeupstream.GoModule{Path: mod, Version: ver,
			Files: map[string]string{"go.mod": "module example.com/lib\n", "evil.go": "package lib\n"}})
		fs := map[string][]byte{ver + ".zip": other.Zip(mod, ver), ver + ".mod": g.Mod(mod, ver)}
		fx := newFixture(t, core.PackageRef{Format: core.FormatGo, Name: mod}, ver, fs, nil)
		fx.pin(ver + ".zip")
		want(t, scan(t, fx, goSource{m: m()}), core.VerdictFail, RuleChecksum)
	})
	t.Run("go.mod differs", func(t *testing.T) {
		fs := map[string][]byte{ver + ".zip": g.Zip(mod, ver), ver + ".mod": []byte("module example.com/lib\n\nrequire evil.example v1.0.0\n")}
		fx := newFixture(t, core.PackageRef{Format: core.FormatGo, Name: mod}, ver, fs, nil)
		fx.pin(ver + ".zip")
		want(t, scan(t, fx, goSource{m: m()}), core.VerdictFail, RuleChecksum)
	})
	t.Run("lookup signed by another key", func(t *testing.T) {
		mm := m()
		mm.Key = fakeupstream.NewGoProxy(t).Key
		want(t, scan(t, newFx(), goSource{m: mm}), core.VerdictFail, RuleSig)
	})
	t.Run("stored lookup altered", func(t *testing.T) {
		mm := m()
		mm.Lookup = bytes.Replace(mm.Lookup, []byte("h1:"), []byte("h1:A"), 1)
		want(t, scan(t, newFx(), goSource{m: mm}), core.VerdictFail, RuleChecksum)
	})
	t.Run("no material", func(t *testing.T) {
		want(t, scan(t, newFx(), goSource{}), core.VerdictError, RuleMaterial)
		want(t, scan(t, newFx(), fakeSource{}), core.VerdictError, RuleMaterial)
	})
}
