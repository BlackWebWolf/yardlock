package check

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/BlackWebWolf/yardlock/internal/core"
)

type stub struct{ name string }

func (s stub) Name() string           { return s.name }
func (stub) Applies(core.Format) bool { return true }
func (s stub) Scan(context.Context, core.Artifact) (core.ScanVerdict, error) {
	return core.ScanVerdict{Scanner: s.name, Status: core.VerdictPass}, nil
}

func desc(name string, kinds ...Kind) Descriptor {
	return Descriptor{Name: name, Kinds: kinds, Formats: []core.Format{core.FormatNPM},
		New: func(Deps) (core.Scanner, error) { return stub{name}, nil }}
}

func TestRegistryValidation(t *testing.T) {
	inert := desc("noop")
	inert.Inert = true
	conflict := desc("b", KindVulnerability)
	conflict.Settings = []Setting{{Key: "CACHE", Default: "/b"}}
	shared := desc("a", KindVulnerability)
	shared.Settings = []Setting{{Key: "CACHE", Default: "/a"}}
	badBinary := desc("c", KindVulnerability)
	badBinary.Binaries = []string{"C_BINARY"}
	noFormats := desc("d", KindMalware)
	noFormats.Formats = nil
	cases := []struct {
		name string
		ds   []Descriptor
		want string
	}{
		{"duplicate name", []Descriptor{desc("trivy", KindVulnerability), desc("trivy", KindVulnerability)}, "registered twice"},
		{"bad name", []Descriptor{desc("Trivy", KindVulnerability)}, "invalid name"},
		{"reserved name", []Descriptor{desc("combined", KindVulnerability)}, "invalid name"},
		{"no kinds", []Descriptor{desc("x")}, "no kinds"},
		{"bad kind", []Descriptor{desc("x", "Vuln")}, "invalid kind"},
		{"no constructor", []Descriptor{{Name: "x", Kinds: []Kind{KindEOL}, Formats: []core.Format{core.FormatOCI}}}, "no constructor"},
		{"no formats", []Descriptor{noFormats}, "no formats"},
		{"bad format", []Descriptor{{Name: "x", Kinds: []Kind{KindEOL}, Formats: []core.Format{"pypi"}, New: desc("x").New}}, "unknown format"},
		{"named like a kind", []Descriptor{desc("eol", KindVulnerability), desc("x", KindEOL)}, "named like a kind"},
		{"setting default conflict", []Descriptor{shared, conflict}, "differs"},
		{"binary not a setting", []Descriptor{badBinary}, "not a declared setting"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if _, err := New(c.ds...); err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("err %v, want %q", err, c.want)
			}
		})
	}
	if _, err := New(inert, desc("integrity", KindIntegrity), desc("trivy", KindVulnerability)); err != nil {
		t.Fatal(err)
	}
}

func TestRegistryKinds(t *testing.T) {
	inert := desc("noop", KindVulnerability)
	inert.Inert = true
	oci := desc("eol", KindEOL)
	oci.Formats = []core.Format{core.FormatOCI}
	r := MustNew(inert, desc("trivy", KindVulnerability), desc("grype", KindVulnerability, KindEOL), oci)
	if !r.IsKind(KindVulnerability) || !r.IsKind(KindEOL) || r.IsKind(KindLicense) {
		t.Fatalf("kinds %v", r.Kinds())
	}
	if !r.HasKind("grype", KindEOL) || r.HasKind("trivy", KindEOL) || r.HasKind("noop", KindVulnerability) || r.HasKind("nope", KindEOL) {
		t.Fatal("HasKind")
	}
	if got := r.Providers(KindVulnerability, core.FormatNPM); !slices.Equal(got, []string{"trivy", "grype"}) {
		t.Fatalf("providers %v", got)
	}
	if got := r.Providers(KindEOL, core.FormatOCI); !slices.Equal(got, []string{"eol"}) {
		t.Fatalf("providers %v", got)
	}
	if !r.Applies("eol", core.FormatOCI) || r.Applies("eol", core.FormatNPM) || r.Applies("nope", core.FormatNPM) {
		t.Fatal("Applies")
	}
	r2, err := r.With(desc("acme", KindLicense))
	if err != nil || !r2.IsKind(KindLicense) || r.IsKind(KindLicense) {
		t.Fatalf("With: %v", err)
	}
	if _, err := r.With(desc("trivy", KindVulnerability)); err == nil {
		t.Fatal("With accepted a duplicate")
	}
}

func TestBuildAndUpdate(t *testing.T) {
	var got map[string]string
	d := desc("acme", KindVulnerability)
	d.Settings = []Setting{{Key: "ACME_LEVEL", Default: "high"}, {Key: "ACME_DIR"}, {Key: "ACME_BINARY", Default: "sh"}}
	d.Binaries = []string{"ACME_BINARY"}
	d.New = func(dd Deps) (core.Scanner, error) {
		got = map[string]string{"level": dd.Setting("ACME_LEVEL"), "dir": dd.Setting("ACME_DIR")}
		return stub{"acme"}, nil
	}
	var updated bool
	d.UpdateDB = func(context.Context, Deps) error { updated = true; return nil }
	r := MustNew(d, desc("plain", KindMalware))
	ss, err := r.Build([]string{"acme", "plain"}, Deps{Setting: func(k string) string { return map[string]string{"ACME_DIR": "/db"}[k] }})
	if err != nil || len(ss) != 2 {
		t.Fatalf("build: %v %v", ss, err)
	}
	if got["level"] != "high" || got["dir"] != "/db" {
		t.Fatalf("settings %v", got)
	}
	if _, err := r.Build([]string{"clamav"}, Deps{}); !errors.Is(err, ErrUnknown) {
		t.Fatalf("unknown: %v", err)
	}
	if _, err := r.Build([]string{"acme"}, Deps{Setting: func(k string) string {
		return map[string]string{"ACME_BINARY": "/nonexistent/acme"}[k]
	}}); err == nil {
		t.Fatal("missing binary built")
	}
	wrong := desc("liar", KindMalware)
	wrong.New = func(Deps) (core.Scanner, error) { return stub{"other"}, nil }
	if _, err := MustNew(wrong).Build([]string{"liar"}, Deps{}); err == nil {
		t.Fatal("name mismatch built")
	}
	if got := r.Updatable([]string{"plain", "acme", "nope"}); !slices.Equal(got, []string{"acme"}) {
		t.Fatalf("updatable %v", got)
	}
	if err := r.UpdateDB(t.Context(), "acme", Deps{}); err != nil || !updated {
		t.Fatalf("update: %v", err)
	}
	if err := r.UpdateDB(t.Context(), "plain", Deps{}); err == nil {
		t.Fatal("plain has no database")
	}
	if keys := r.Settings(); len(keys) != 3 || keys[0].Key != "ACME_BINARY" {
		t.Fatalf("settings %v", keys)
	}
}
