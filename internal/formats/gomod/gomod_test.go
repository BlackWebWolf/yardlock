package gomod

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/BlackWebWolf/yardlock/internal/core"
	"github.com/BlackWebWolf/yardlock/internal/testutil/fakeupstream"
)

func TestParsePath(t *testing.T) {
	for _, tc := range []struct {
		in   string
		want proxyRequest
	}{
		{"github.com/!burnt!sushi/toml/@v/list", proxyRequest{Module: "github.com/BurntSushi/toml", Kind: reqList}},
		{"github.com/!burnt!sushi/toml/@latest", proxyRequest{Module: "github.com/BurntSushi/toml", Kind: reqLatest}},
		{"golang.org/x/text/@v/v0.3.0.info", proxyRequest{Module: "golang.org/x/text", Version: "v0.3.0", Kind: reqInfo}},
		{"example.com/m/@v/v2.0.0+incompatible.mod", proxyRequest{Module: "example.com/m", Version: "v2.0.0+incompatible", Kind: reqMod}},
		{"example.com/m/@v/v0.0.0-20260102030405-abcdefabcdef.zip", proxyRequest{Module: "example.com/m", Version: "v0.0.0-20260102030405-abcdefabcdef", Kind: reqZip}},
		{"example.com/m/@v/v1.0.0-!r!c1.zip", proxyRequest{Module: "example.com/m", Version: "v1.0.0-RC1", Kind: reqZip}},
	} {
		got, err := ParsePath(tc.in)
		if err != nil || got != tc.want {
			t.Errorf("ParsePath(%q) = %+v, %v; want %+v", tc.in, got, err, tc.want)
		}
	}
	for _, bad := range []string{"", "example.com/m", "example.com/m/@v/", "example.com/m/@v/.zip", "example.com/M/@v/list", "example.com/m/@v/v1.0.0.tar"} {
		if _, err := ParsePath(bad); !errors.Is(err, core.ErrInvalid) {
			t.Errorf("ParsePath(%q) err = %v, want ErrInvalid", bad, err)
		}
	}
}

func TestCheckVersion(t *testing.T) {
	ok := [][2]string{
		{"example.com/m", "v1.2.3"},
		{"example.com/m", "v2.0.0+incompatible"},
		{"example.com/m/v2", "v2.1.0"},
		{"example.com/m", "v0.0.0-20260102030405-abcdefabcdef"},
		{"gopkg.in/yaml.v3", "v3.0.1"},
	}
	for _, c := range ok {
		if err := CheckVersion(c[0], c[1]); err != nil {
			t.Errorf("CheckVersion(%s, %s) = %v", c[0], c[1], err)
		}
	}
	bad := [][2]string{
		{"example.com/m", "v2.0.0"},
		{"example.com/m/v2", "v1.0.0"},
		{"example.com/m", "v1.2"},
		{"example.com/m", "master"},
		{"Example.com/m", "v1.0.0"},
	}
	for _, c := range bad {
		if err := CheckVersion(c[0], c[1]); !errors.Is(err, core.ErrInvalid) {
			t.Errorf("CheckVersion(%s, %s) = %v, want ErrInvalid", c[0], c[1], err)
		}
	}
}

func TestLatest(t *testing.T) {
	for _, tc := range []struct {
		in   []string
		want string
	}{
		{[]string{"v1.0.0", "v1.2.0", "v1.10.0-rc1"}, "v1.2.0"},
		{[]string{"v1.10.0-rc1", "v1.2.0-beta"}, "v1.10.0-rc1"},
		{[]string{"v0.0.0-20250101000000-aaaaaaaaaaaa", "v0.0.0-20260101000000-bbbbbbbbbbbb"}, "v0.0.0-20260101000000-bbbbbbbbbbbb"},
		{[]string{"v0.0.0-20260101000000-bbbbbbbbbbbb", "v0.1.0-pre"}, "v0.1.0-pre"},
		{[]string{"v2.0.0+incompatible", "v1.9.0"}, "v2.0.0+incompatible"},
		{nil, ""},
	} {
		if got := Latest(tc.in); got != tc.want {
			t.Errorf("Latest(%v) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestFilterAndMergeList(t *testing.T) {
	a := &Adapter{}
	up := []byte("v1.0.0\nv1.1.0\nnot-a-version\nv1.2.0 2026-01-01T00:00:00Z\n")
	got, _ := a.FilterMetadata(context.Background(), "prod", core.PackageRef{}, up, []core.Version{{Name: "v1.1.0"}, {Name: "v1.2.0"}})
	if string(got) != "v1.1.0\nv1.2.0\n" {
		t.Fatalf("filtered %q", got)
	}
	merged := mergeList([]byte("v1.0.0\n"), []core.Version{{Name: "v1.1.0"}, {Name: "v0.0.0-20260101000000-bbbbbbbbbbbb"}, {Name: "v1.0.0"}})
	if string(merged) != "v1.0.0\nv1.1.0\n" {
		t.Fatalf("merged %q", merged)
	}
}

func TestSumDBLookupAndVerify(t *testing.T) {
	g := fakeupstream.NewGoProxy(t, fakeupstream.GoModule{Path: "example.com/Lib", Version: "v1.0.0",
		Files: map[string]string{"go.mod": "module example.com/Lib\n", "lib.go": "package lib\n"}})
	s, err := ParseSumDB(g.SumDBValue(), http.DefaultClient, nil)
	if err != nil {
		t.Fatal(err)
	}
	if s.Name != g.Name || s.URL != g.SumDB.URL {
		t.Fatalf("parsed %s %s", s.Name, s.URL)
	}
	zh, mh, body, err := s.Lookup(context.Background(), "example.com/Lib", "v1.0.0")
	if err != nil {
		t.Fatal(err)
	}
	gotZip, err := HashZip(bytes.NewReader(g.Zip("example.com/Lib", "v1.0.0")), t.TempDir())
	if err != nil || gotZip != zh {
		t.Fatalf("zip hash %s %v, sumdb %s", gotZip, err, zh)
	}
	gotMod, _ := HashMod(g.Mod("example.com/Lib", "v1.0.0"))
	if gotMod != mh {
		t.Fatalf("mod hash %s, sumdb %s", gotMod, mh)
	}
	lines, err := VerifyLookup(body, s.Key)
	if err != nil {
		t.Fatal(err)
	}
	if z, m := SumLines(lines, "example.com/Lib", "v1.0.0"); z != zh || m != mh {
		t.Fatalf("lines %v", lines)
	}
	other := fakeupstream.NewGoProxy(t)
	if _, err := VerifyLookup(body, other.Key); err == nil || !strings.Contains(err.Error(), "signature") {
		t.Fatalf("foreign key: %v", err)
	}
	if _, _, _, err := s.Lookup(context.Background(), "example.com/Lib", "v9.9.9"); !errors.Is(err, core.ErrNotFound) {
		t.Fatalf("missing version: %v", err)
	}
	if _, err := ParseSumDB("not-a-key", nil, nil); !errors.Is(err, core.ErrInvalid) {
		t.Fatalf("bad key: %v", err)
	}
	def, err := ParseSumDB(DefaultSumDB, nil, nil)
	if err != nil || def.Name != "sum.golang.org" || def.URL != "https://sum.golang.org" {
		t.Fatalf("default: %+v %v", def, err)
	}
}
