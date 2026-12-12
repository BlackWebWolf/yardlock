package lockfile

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/BlackWebWolf/yardlock/internal/core"
)

func parseFixture(t *testing.T, name string) ([]Item, []Warning) {
	t.Helper()
	f, err := os.Open(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.Close() })
	items, warns, err := Parse(name, f)
	if err != nil {
		t.Fatalf("Parse(%s): %v", name, err)
	}
	return items, warns
}

func keys(items []Item) []string {
	var out []string
	for _, it := range items {
		out = append(out, string(it.Format)+":"+it.Package+"@"+it.Version)
	}
	slices.Sort(out)
	return out
}

func checkKeys(t *testing.T, items []Item, want ...string) {
	t.Helper()
	slices.Sort(want)
	if got := keys(items); !slices.Equal(got, want) {
		t.Fatalf("items:\n got %q\nwant %q", got, want)
	}
}

func TestNPMLockV3(t *testing.T) {
	items, warns := parseFixture(t, "package-lock.json")
	checkKeys(t, items,
		"npm:express@4.19.2", "npm:debug@2.6.9", "npm:ms@2.1.3", "npm:ms@2.0.0",
		"npm:@types/node@22.5.4", "npm:undici-types@6.19.8", "npm:string-width@4.2.3")
	if len(warns) != 2 {
		t.Fatalf("warnings = %v", warns)
	}
	for _, it := range items {
		if !strings.HasPrefix(it.Integrity, "sha512-") {
			t.Errorf("%s: integrity %q", it.Package, it.Integrity)
		}
	}
}

func TestNPMLockV1(t *testing.T) {
	items, warns := parseFixture(t, "v1/package-lock.json")
	checkKeys(t, items, "npm:lodash@4.17.21", "npm:@babel/code-frame@7.12.13", "npm:@babel/highlight@7.14.0")
	if len(warns) != 2 {
		t.Fatalf("warnings = %v", warns)
	}
}

func TestTerraformLock(t *testing.T) {
	items, warns := parseFixture(t, ".terraform.lock.hcl")
	checkKeys(t, items,
		"terraform:cloudflare/cloudflare@4.40.0", "terraform:hashicorp/aws@5.62.0",
		"terraform:hashicorp/random@3.6.2", "terraform:example.com/acme/internal@0.3.1")
	if len(warns) != 0 {
		t.Fatalf("warnings = %v", warns)
	}
	for _, it := range items {
		if !strings.HasPrefix(it.Integrity, "h1:") || len(it.Hashes) == 0 {
			t.Errorf("%s: integrity %q hashes %v", it.Package, it.Integrity, it.Hashes)
		}
	}
}

func TestDockerfile(t *testing.T) {
	items, warns := parseFixture(t, "Dockerfile")
	checkKeys(t, items,
		"oci:docker.io/library/golang@1.26-alpine3.20",
		"oci:docker.io/library/node@22",
		"oci:gcr.io/distroless/static-debian12@sha256:6ec5aa99dc335666e79dc64e4a6c8b89c33a543a1967f5e46e4a0a2d1fd4d4f1",
		"oci:ghcr.io/acme/tools@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
	if len(warns) != 3 {
		t.Fatalf("warnings = %v", warns)
	}
}

func TestUpstreamImage(t *testing.T) {
	feeds := func(n string) bool { return n == "staging" || n == "prod" }
	own := []string{"yardlock.localhost:8443", ""}
	for in, want := range map[string]string{
		"node":                                 "docker.io/library/node",
		"bitnami/redis":                        "docker.io/bitnami/redis",
		"docker.io/library/node":               "docker.io/library/node",
		"ghcr.io/kyverno/kyverno":              "ghcr.io/kyverno/kyverno",
		"yardlock.localhost:8443/staging/node": "docker.io/library/node",
		"Yardlock.Localhost:8443/prod/ghcr.io/org/app": "ghcr.io/org/app",
		"yardlock.localhost:8443/staging/library/node": "docker.io/library/node",
		"yardlock.localhost:8443/bitnami/redis":        "docker.io/bitnami/redis",
		"yardlock.localhost/staging/node":              "yardlock.localhost/staging/node",
		"bad name":                                     "bad name",
	} {
		if got := UpstreamImage(in, own, feeds); got != want {
			t.Errorf("UpstreamImage(%q) = %q, want %q", in, got, want)
		}
	}
	if got := UpstreamImage("yardlock.localhost:8443/bitnami/redis", own, nil); got != "docker.io/library/redis" {
		t.Errorf("nil isFeed strips the first element: %q", got)
	}

	df := "ARG REGISTRY=yardlock.localhost:8443\nARG FEED=staging\n" +
		"FROM ${REGISTRY}/${FEED}/node@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef AS build\n" +
		"FROM ${REGISTRY}/${FEED}/docker.io/library/node@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\n"
	items, _, err := Parse("Dockerfile", strings.NewReader(df))
	if err != nil {
		t.Fatal(err)
	}
	checkKeys(t, StripOwnRegistry(items, own, feeds),
		"oci:docker.io/library/node@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
}

func TestCompose(t *testing.T) {
	items, warns := parseFixture(t, "docker-compose.yml")
	checkKeys(t, items,
		"oci:docker.io/library/postgres@16.3", "oci:docker.io/library/redis@7.2-alpine",
		"oci:ghcr.io/acme/shop@latest",
		"oci:docker.io/library/nginx@sha256:fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210")
	if len(warns) != 5 {
		t.Fatalf("warnings = %v", warns)
	}
}

func TestKubernetes(t *testing.T) {
	items, _ := parseFixture(t, "k8s.yaml")
	checkKeys(t, items,
		"oci:registry.k8s.io/busybox@1.36",
		"oci:ghcr.io/acme/shop@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
		"oci:quay.io/prometheus/node-exporter@v1.8.2",
		"oci:docker.io/library/alpine@latest")
}

func TestTools(t *testing.T) {
	items, warns := parseFixture(t, "yardlock-tools.yaml")
	checkKeys(t, items, "raw:hashicorp/terragrunt@0.99.4", "raw:kubernetes/kubectl@1.35.0")
	if items[0].Integrity != "sha256:8f0c1a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f708192a3b4c5d6e7" || len(warns) != 1 {
		t.Fatalf("items %+v warns %v", items, warns)
	}
}

func TestToCreateRequest(t *testing.T) {
	items, _ := parseFixture(t, ".terraform.lock.hcl")
	nitems, _ := parseFixture(t, "package-lock.json")
	all := append(append([]Item(nil), items...), nitems...)
	all = append(all, items...)
	req, err := ToCreateRequest(all, []string{"dev"}, "bump")
	if err != nil {
		t.Fatal(err)
	}
	if len(req.Items) != len(items)+len(nitems) {
		t.Fatalf("got %d items", len(req.Items))
	}
	b, err := json.Marshal(req)
	if err != nil || !bytes.Contains(b, []byte(`"feeds":["dev"]`)) || !bytes.Contains(b, []byte(`"reason":"bump"`)) {
		t.Fatalf("%s %v", b, err)
	}
	for _, bad := range []struct {
		items []Item
		feeds []string
	}{{nil, []string{"dev"}}, {items, nil}} {
		if _, err := ToCreateRequest(bad.items, bad.feeds, ""); !errors.Is(err, core.ErrInvalid) {
			t.Errorf("want ErrInvalid, got %v", err)
		}
	}
	var many []Item
	for i := range MaxItems + 1 {
		many = append(many, Item{Format: core.FormatNPM, Package: "p", Version: strings.Repeat("1", i+1)})
	}
	if _, err := ToCreateRequest(many, []string{"dev"}, ""); !errors.Is(err, core.ErrInvalid) {
		t.Errorf("want ErrInvalid for too many items, got %v", err)
	}
}

func TestMalformed(t *testing.T) {
	cases := map[string]string{
		"package-lock.json":   `{"packages": `,
		".terraform.lock.hcl": `provider "x" {`,
		"Dockerfile":          "FROM a b c d\n",
		"k8s.yaml":            "a: [1,\n",
		"yardlock-tools.yaml": "tools:\n  - name: x\n",
	}
	for name, body := range cases {
		if _, _, err := Parse(name, strings.NewReader(body)); !errors.Is(err, core.ErrInvalid) {
			t.Errorf("%s: want ErrInvalid, got %v", name, err)
		}
	}
	if _, _, err := Parse("Gemfile.lock", strings.NewReader("")); !errors.Is(err, ErrUnsupported) {
		t.Errorf("want ErrUnsupported, got %v", err)
	}
}

func FuzzParseNPM(f *testing.F) {
	for _, n := range []string{"package-lock.json", "v1/package-lock.json"} {
		b, _ := os.ReadFile(filepath.Join("testdata", n))
		f.Add(b)
	}
	f.Add([]byte(`{"packages":{"node_modules/a":{"version":"1"}}}`))
	f.Fuzz(func(t *testing.T, b []byte) {
		_, _, _ = Parse("package-lock.json", bytes.NewReader(b))
	})
}

func FuzzParseTerraform(f *testing.F) {
	b, _ := os.ReadFile(filepath.Join("testdata", ".terraform.lock.hcl"))
	f.Add(b)
	f.Add([]byte(`provider "a/b" { version = 1 hashes = {} }`))
	f.Fuzz(func(t *testing.T, b []byte) {
		_, _, _ = Parse(".terraform.lock.hcl", bytes.NewReader(b))
	})
}

func TestChartLock(t *testing.T) {
	items, warns := parseFixture(t, "Chart.lock")
	checkKeys(t, items, "helm:https://charts.bitnami.com/bitnami/redis@19.6.4", "helm:registry-1.docker.io/bitnamicharts/postgresql@15.5.20")
	if len(warns) != 2 {
		t.Fatalf("warnings = %v", warns)
	}
}
