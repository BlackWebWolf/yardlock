package helm

import (
	"bytes"

	"crypto/sha256"
	"encoding/hex"
	"errors"
	"github.com/ProtonMail/go-crypto/openpgp"
	"strings"
	"testing"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/BlackWebWolf/yardlock/internal/core"
	"github.com/BlackWebWolf/yardlock/internal/testutil/fakeupstream"
)

const sampleIndex = `apiVersion: v1
entries:
  demo:
  - name: demo
    version: 0.1.0
    digest: 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
    created: 2026-11-01T10:00:00Z
    urls: [charts/demo-0.1.0.tgz]
  - name: demo
    version: 0.10.0
    digest: nothex
    created: "2026-11-02T10:00:00Z"
    urls: ["https://cdn.example/demo-0.10.0.tgz", "ftp://x/y"]
  - name: demo
    version: 1.0.0-rc.1
    urls: ["file:///etc/passwd"]
`

func TestIndexEntries(t *testing.T) {
	ix, err := parseIndex([]byte(sampleIndex))
	if err != nil {
		t.Fatal(err)
	}
	e, ok := ix.find("demo", "0.1.0")
	if !ok || e.Digest() != "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef" || e.Created() == nil {
		t.Fatalf("entry %v", e)
	}
	if u, err := e.URL("https://charts.example/sub"); err != nil || u != "https://charts.example/sub/charts/demo-0.1.0.tgz" {
		t.Fatalf("url %q %v", u, err)
	}
	e10, _ := ix.find("demo", "0.10.0")
	if e10.Digest() != "" || e10.Created() == nil {
		t.Fatalf("0.10.0 digest %q created %v", e10.Digest(), e10.Created())
	}
	if u, _ := e10.URL("https://charts.example"); u != "https://cdn.example/demo-0.10.0.tgz" {
		t.Fatalf("absolute url %q", u)
	}
	rc, _ := ix.find("demo", "1.0.0-rc.1")
	if _, err := rc.URL("https://charts.example"); err == nil {
		t.Fatal("file url accepted")
	}
	if _, ok := ix.find("demo", "9.9.9"); ok {
		t.Fatal("found a missing version")
	}

	pinned := core.Digest("sha256:" + strings.Repeat("b", 64))
	s := served(e10, "demo", "0.10.0", pinned)
	if s.Digest() != pinned || s["urls"].([]any)[0] != "charts/demo/0.10.0/demo-0.10.0.tgz" || s["apiVersion"] != "v2" {
		t.Fatalf("served %v", s)
	}
	if _, ok := e10["apiVersion"]; ok {
		t.Fatal("served mutated the upstream entry")
	}
	b, err := entryJSON(s)
	if err != nil {
		t.Fatal(err)
	}
	back, err := entryFromJSON(b)
	if err != nil || back.Version() != "0.10.0" {
		t.Fatalf("round trip %v %v", back, err)
	}

	out, err := renderIndex(map[string][]Entry{"demo": {served(e, "demo", "0.1.0", pinned), s}}, time.Unix(0, 0))
	if err != nil {
		t.Fatal(err)
	}
	var got struct {
		Entries map[string][]struct{ Version string } `yaml:"entries"`
	}
	if err := yaml.Unmarshal(out, &got); err != nil {
		t.Fatal(err)
	}
	if v := got.Entries["demo"]; len(v) != 2 || v[0].Version != "0.10.0" || v[1].Version != "0.1.0" {
		t.Fatalf("order %+v", v)
	}
	if _, err := parseIndex([]byte("entries: [")); err == nil {
		t.Fatal("bad yaml accepted")
	}
}

func TestNames(t *testing.T) {
	a := &Adapter{cfg: Config{Repositories: map[string]string{"acme": "https://charts.acme.example/stable"}}}
	for in, want := range map[string]string{
		"acme/demo": "acme/demo",
		"https://charts.acme.example/stable/demo": "acme/demo",
		"other/demo":   "",
		"acme/../demo": "",
		"acme/Demo!":   "",
	} {
		ref, err := a.canonical(in)
		if want == "" {
			if err == nil {
				t.Errorf("%s accepted as %s", in, ref.Name)
			}
			continue
		}
		if err != nil || ref.Name != want || ref.Format != core.FormatHelm {
			t.Errorf("%s = %+v %v", in, ref, err)
		}
	}
	if _, err := a.canonical("ghcr.io/acme/charts/demo"); err == nil {
		t.Error("oci name accepted without an oci source")
	}
	for name, oci := range map[string]bool{"oci://ghcr.io/a/b": true, "ghcr.io/a/b": true, "localhost/a": true, "registry:5000/a": true, "acme/demo": false} {
		if IsOCIName(name) != oci {
			t.Errorf("IsOCIName(%s) != %v", name, oci)
		}
	}
	if !validVersion("1.2.3+build.1") || validVersion("1.2.3/../x") || !validChart("my-chart_2") || validChart("../x") {
		t.Error("validators")
	}
}

func TestProvenance(t *testing.T) {
	tgz := fakeupstream.ChartArchive("demo", "0.1.0", "1.0.0")
	sum := sha256.Sum256(tgz)
	d := core.Digest("sha256:" + hex.EncodeToString(sum[:]))
	signer, err := fakeupstream.NewHelmRepoSigner()
	if err != nil {
		t.Fatal(err)
	}
	prov := fakeupstream.SignChart(t, signer, "demo", "0.1.0", tgz)
	if got, err := provDigest(provPlain(prov), "demo-0.1.0.tgz"); err != nil || got != d {
		t.Fatalf("prov digest %s %v", got, err)
	}
	ring := openRing(t, signer)
	if who, err := VerifyProv(ring, prov, "demo-0.1.0.tgz", d); err != nil || !strings.Contains(who, "charts@example.test") {
		t.Fatalf("verify %q %v", who, err)
	}
	if _, err := VerifyProv(ring, prov, "demo-0.1.0.tgz", core.Digest("sha256:"+strings.Repeat("0", 64))); !errors.Is(err, ErrProvenance) {
		t.Fatalf("other digest: %v", err)
	}
	other, _ := fakeupstream.NewHelmRepoSigner()
	if _, err := VerifyProv(openRing(t, other), prov, "demo-0.1.0.tgz", d); !errors.Is(err, ErrProvenance) {
		t.Fatalf("other key: %v", err)
	}
	tampered := strings.Replace(string(prov), "name: demo", "name: evil", 1)
	if _, err := VerifyProv(ring, []byte(tampered), "demo-0.1.0.tgz", d); !errors.Is(err, ErrProvenance) {
		t.Fatalf("tampered body: %v", err)
	}
	if _, err := VerifyProv(ring, []byte("not signed"), "demo-0.1.0.tgz", d); !errors.Is(err, ErrProvenance) {
		t.Fatalf("unsigned: %v", err)
	}

	var none *Verifier
	if none.Enabled() {
		t.Fatal("nil verifier enabled")
	}
	v, err := NewVerifier(nil, nil)
	if err != nil || v.Enabled() {
		t.Fatalf("empty keyring %v", err)
	}
	if err := v.Check(t.Context(), core.Version{}, "demo-0.1.0.tgz", d, []byte("garbage")); err != nil {
		t.Fatalf("no keyring must not verify: %v", err)
	}
	if _, err := NewVerifier([]byte("not a key"), nil); err == nil {
		t.Fatal("bad keyring accepted")
	}
}

func openRing(t *testing.T, e *openpgp.Entity) openpgp.EntityList {
	t.Helper()
	var b bytes.Buffer
	if err := e.Serialize(&b); err != nil {
		t.Fatal(err)
	}
	ring, err := ReadKeyring(b.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	return ring
}
