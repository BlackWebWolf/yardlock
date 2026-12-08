package npm_test

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/BlackWebWolf/yardlock/internal/core"
	"github.com/BlackWebWolf/yardlock/internal/formats/npm"
)

const base = "https://yardlock.example"

type packument struct {
	Name     string                    `json:"name"`
	Tags     map[string]string         `json:"dist-tags"`
	Versions map[string]map[string]any `json:"versions"`
	Time     map[string]string         `json:"time"`
}

func build(name string, tags map[string]string, versions ...string) []byte {
	vs := map[string]any{}
	times := map[string]string{"created": "2023-01-01T00:00:00.000Z"}
	for i, v := range versions {
		vs[v] = map[string]any{
			"name": name, "version": v,
			"dist": map[string]any{
				"tarball":    fmt.Sprintf("https://registry.npmjs.org/%s/-/%s-%s.tgz", name, name[strings.LastIndex(name, "/")+1:], v),
				"integrity":  "sha512-AAAA" + v,
				"shasum":     "sha1-" + v,
				"signatures": []map[string]string{{"keyid": "k", "sig": "s" + v}},
			},
		}
		times[v] = fmt.Sprintf("2023-01-%02dT00:00:00.000Z", i+2)
	}
	times["modified"] = "2023-02-01T00:00:00.000Z"
	b, _ := json.Marshal(map[string]any{
		"name": name, "dist-tags": tags, "versions": vs, "time": times,
		"description": "kept", "readme": "hello",
	})
	return b
}

func approvedOf(names ...string) []core.Version {
	out := make([]core.Version, len(names))
	for i, n := range names {
		out[i] = core.Version{Name: n}
	}
	return out
}

func filter(t *testing.T, name string, doc []byte, approved ...string) packument {
	t.Helper()
	out, err := npm.Filter(base, "prod", name, doc, approvedOf(approved...))
	if err != nil {
		t.Fatal(err)
	}
	var p packument
	if err := json.Unmarshal(out, &p); err != nil {
		t.Fatal(err)
	}
	return p
}

func keys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

func TestFilterVersionsTimeAndTags(t *testing.T) {
	doc := build("tiny", map[string]string{"latest": "2.0.0", "next": "3.0.0-rc.1", "legacy": "1.0.0"},
		"1.0.0", "1.1.0", "2.0.0", "3.0.0-rc.1")
	p := filter(t, "tiny", doc, "1.0.0", "1.1.0")
	if got := keys(p.Versions); !slices.Equal(got, []string{"1.0.0", "1.1.0"}) {
		t.Fatalf("versions = %v", got)
	}
	if got := keys(p.Time); !slices.Equal(got, []string{"1.0.0", "1.1.0", "created", "modified"}) {
		t.Fatalf("time = %v", got)
	}
	want := map[string]string{"latest": "1.1.0", "legacy": "1.0.0"}
	if fmt.Sprint(p.Tags) != fmt.Sprint(want) {
		t.Fatalf("dist-tags = %v, want %v", p.Tags, want)
	}
}

func TestFilterLatest(t *testing.T) {
	tests := map[string]struct {
		tags     map[string]string
		approved []string
		want     string
	}{
		"upstream latest approved stays": {map[string]string{"latest": "1.0.0"}, []string{"1.0.0", "2.0.0"}, "1.0.0"},
		"unapproved latest repoints to highest": {map[string]string{"latest": "3.0.0"},
			[]string{"1.0.0", "2.0.0", "2.10.0", "2.9.0"}, "2.10.0"},
		"semver not lexical":             {nil, []string{"1.9.0", "1.10.0"}, "1.10.0"},
		"prerelease skipped":             {map[string]string{"latest": "3.0.0"}, []string{"1.0.0", "2.0.0-rc.1"}, "1.0.0"},
		"only prereleases":               {map[string]string{"latest": "3.0.0"}, []string{"2.0.0-alpha.1", "2.0.0-beta.2", "2.0.0-beta.10"}, "2.0.0-beta.10"},
		"stable beats higher prerelease": {nil, []string{"1.0.0", "2.0.0-rc.1"}, "1.0.0"},
		"missing dist-tags":              {nil, []string{"0.1.0"}, "0.1.0"},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			all := []string{"1.0.0", "1.9.0", "1.10.0", "2.0.0", "2.0.0-alpha.1", "2.0.0-beta.2", "2.0.0-beta.10", "2.0.0-rc.1", "2.9.0", "2.10.0", "3.0.0", "0.1.0"}
			p := filter(t, "tiny", build("tiny", tc.tags, all...), tc.approved...)
			if p.Tags["latest"] != tc.want {
				t.Fatalf("latest = %q, want %q", p.Tags["latest"], tc.want)
			}
		})
	}
}

func TestFilterTarballRewriteAndIntegrity(t *testing.T) {
	doc := build("tiny", map[string]string{"latest": "1.0.0"}, "1.0.0", "2.0.0")
	out, err := npm.Filter(base+"/", "prod", "tiny", doc, approvedOf("1.0.0"))
	if err != nil {
		t.Fatal(err)
	}
	var p struct {
		Versions map[string]struct {
			Dist map[string]any `json:"dist"`
		} `json:"versions"`
	}
	if err := json.Unmarshal(out, &p); err != nil {
		t.Fatal(err)
	}
	d := p.Versions["1.0.0"].Dist
	if d["tarball"] != base+"/prod/npm/tiny/-/tiny-1.0.0.tgz" {
		t.Fatalf("tarball = %v", d["tarball"])
	}
	if d["integrity"] != "sha512-AAAA1.0.0" || d["shasum"] != "sha1-1.0.0" || fmt.Sprint(d["signatures"]) != "[map[keyid:k sig:s1.0.0]]" {
		t.Fatalf("integrity fields changed: %v", d)
	}
	if strings.Contains(string(out), "registry.npmjs.org") || strings.Contains(string(out), "2.0.0") {
		t.Fatalf("leaked upstream data: %s", out)
	}
	if !strings.Contains(string(out), `"description":"kept"`) {
		t.Fatal("unknown field dropped")
	}
}

func TestFilterScoped(t *testing.T) {
	doc := build("@yardlock/tiny-c", map[string]string{"latest": "1.0.0"}, "1.0.0")
	out, err := npm.Filter(base, "staging", "@yardlock/tiny-c", doc, approvedOf("1.0.0"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(out), base+"/staging/npm/@yardlock/tiny-c/-/tiny-c-1.0.0.tgz") {
		t.Fatalf("scoped tarball not rewritten: %s", out)
	}
}

func TestFilterNothingApproved(t *testing.T) {
	p := filter(t, "tiny", build("tiny", map[string]string{"latest": "1.0.0"}, "1.0.0"))
	if len(p.Versions) != 0 || len(p.Tags) != 0 {
		t.Fatalf("not empty: %+v", p)
	}
}

func TestAbbreviate(t *testing.T) {
	doc := build("tiny", map[string]string{"latest": "1.0.0"}, "1.0.0", "2.0.0")
	full, err := npm.Filter(base, "prod", "tiny", doc, approvedOf("1.0.0"))
	if err != nil {
		t.Fatal(err)
	}
	out, err := npm.Abbreviate(full)
	if err != nil {
		t.Fatal(err)
	}
	var p struct {
		Name     string                    `json:"name"`
		Modified string                    `json:"modified"`
		Tags     map[string]string         `json:"dist-tags"`
		Versions map[string]map[string]any `json:"versions"`
	}
	if err := json.Unmarshal(out, &p); err != nil {
		t.Fatal(err)
	}
	if p.Name != "tiny" || p.Modified == "" || p.Tags["latest"] != "1.0.0" || len(p.Versions) != 1 {
		t.Fatalf("abbreviated = %s", out)
	}
	if _, ok := p.Versions["1.0.0"]["description"]; ok {
		t.Fatal("full-only field kept")
	}
	if p.Versions["1.0.0"]["dist"] == nil {
		t.Fatal("dist missing")
	}
}

func TestValidName(t *testing.T) {
	for n, want := range map[string]bool{
		"lodash": true, "@scope/pkg": true, "a.b_c-d": true, "": false, "@scope": false,
		"../x": false, "a/b": false, "@a/b/c": false, "a b": false, "a?b": false,
	} {
		if npm.ValidName(n) != want {
			t.Errorf("ValidName(%q) != %v", n, want)
		}
	}
}
