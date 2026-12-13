package fakeupstream

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/armor"
	"github.com/ProtonMail/go-crypto/openpgp/clearsign"
	"github.com/ProtonMail/go-crypto/openpgp/packet"
	"github.com/google/go-containerregistry/pkg/name"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/google/go-containerregistry/pkg/v1/static"
	"github.com/google/go-containerregistry/pkg/v1/types"
)

// HelmChart is one chart version the fake repository publishes.
type HelmChart struct {
	Name, Version string
	TGZ, Prov     []byte
	// AbsoluteURL lists the archive by absolute URL instead of relative to the repository.
	AbsoluteURL bool
}

// HelmRepo is a classic Helm chart repository: index.yaml with digests, archives under charts/ and a .prov
// signed by Signer for "demo" 0.1.0.
type HelmRepo struct {
	Server *httptest.Server
	URL    string
	Signer *openpgp.Entity
	// Keyring is the signer's public key in the GnuPG legacy binary format helm --keyring reads; Armored is the same key armored.
	Keyring, Armored []byte

	mu       sync.Mutex
	charts   []HelmChart
	tampered map[string]bool
	gets     map[string]int
}

// NewHelmRepoSigner makes a signing key helm --verify accepts (RSA).
func NewHelmRepoSigner() (*openpgp.Entity, error) {
	return openpgp.NewEntity("Chart Signer", "", "charts@example.test", &packet.Config{RSABits: 2048, DefaultHash: crypto.SHA256})
}

// NewHelmRepo publishes demo 0.1.0 (signed), demo 0.2.0 (absolute URL, unsigned) and other 1.0.0.
func NewHelmRepo(tb testing.TB) *HelmRepo {
	tb.Helper()
	e, err := NewHelmRepoSigner()
	if err != nil {
		tb.Fatal(err)
	}
	h := &HelmRepo{Signer: e, tampered: map[string]bool{}, gets: map[string]int{}}
	var pub bytes.Buffer
	if err := e.Serialize(&pub); err != nil {
		tb.Fatal(err)
	}
	h.Keyring = pub.Bytes()
	var arm bytes.Buffer
	w, _ := armor.Encode(&arm, openpgp.PublicKeyType, nil)
	_ = e.Serialize(w)
	_ = w.Close()
	h.Armored = arm.Bytes()

	demo1 := ChartArchive("demo", "0.1.0", "1.25.0")
	h.charts = []HelmChart{
		{Name: "demo", Version: "0.1.0", TGZ: demo1, Prov: SignChart(tb, e, "demo", "0.1.0", demo1)},
		{Name: "demo", Version: "0.2.0", TGZ: ChartArchive("demo", "0.2.0", "1.26.0"), AbsoluteURL: true},
		{Name: "other", Version: "1.0.0", TGZ: ChartArchive("other", "1.0.0", "3.0.0")},
	}
	h.Server = httptest.NewServer(http.HandlerFunc(h.serve))
	h.URL = h.Server.URL
	tb.Cleanup(h.Server.Close)
	return h
}

// Chart returns a published chart version.
func (h *HelmRepo) Chart(name, version string) HelmChart {
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, c := range h.charts {
		if c.Name == name && c.Version == version {
			return c
		}
	}
	return HelmChart{}
}

// SetTampered makes the repository serve different bytes for a file (index.yaml keeps the original digest).
func (h *HelmRepo) SetTampered(file string, on bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.tampered[file] = on
}

// SetProv replaces the provenance file of a chart version.
func (h *HelmRepo) SetProv(name, version string, prov []byte) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for i, c := range h.charts {
		if c.Name == name && c.Version == version {
			h.charts[i].Prov = prov
		}
	}
}

// Gets counts GET requests per path.
func (h *HelmRepo) Gets(p string) int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.gets[p]
}

func (h *HelmRepo) serve(w http.ResponseWriter, r *http.Request) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.gets[r.URL.Path]++
	if r.URL.Path == "/index.yaml" {
		w.Header().Set("Content-Type", "application/x-yaml")
		_, _ = w.Write(h.index())
		return
	}
	file := strings.TrimPrefix(r.URL.Path, "/charts/")
	for _, c := range h.charts {
		base := c.Name + "-" + c.Version + ".tgz"
		switch {
		case file == base:
			b := c.TGZ
			if h.tampered[base] {
				b = tamper(b)
			}
			_, _ = w.Write(b)
			return
		case file == base+".prov" && c.Prov != nil:
			_, _ = w.Write(c.Prov)
			return
		}
	}
	http.NotFound(w, r)
}

func (h *HelmRepo) index() []byte {
	var b strings.Builder
	b.WriteString("apiVersion: v1\nentries:\n")
	byName := map[string][]HelmChart{}
	var names []string
	for _, c := range h.charts {
		if _, ok := byName[c.Name]; !ok {
			names = append(names, c.Name)
		}
		byName[c.Name] = append(byName[c.Name], c)
	}
	for _, n := range names {
		fmt.Fprintf(&b, "  %s:\n", n)
		for _, c := range byName[n] {
			sum := sha256.Sum256(c.TGZ)
			u := "charts/" + c.Name + "-" + c.Version + ".tgz"
			if c.AbsoluteURL {
				u = h.URL + "/" + u
			}
			fmt.Fprintf(&b, "  - apiVersion: v2\n    name: %s\n    version: %s\n    appVersion: \"1.0\"\n    description: %s chart\n"+
				"    created: \"2026-11-01T10:00:00Z\"\n    digest: %s\n    urls:\n    - %s\n", c.Name, c.Version, c.Name, hex.EncodeToString(sum[:]), u)
		}
	}
	b.WriteString("generated: \"2026-12-01T00:00:00Z\"\n")
	return []byte(b.String())
}

// ChartArchive builds a chart archive whose default values deploy nginx:<appVersion> and a sidecar image.
func ChartArchive(chart, version, appVersion string) []byte {
	files := []struct{ name, body string }{
		{"Chart.yaml", fmt.Sprintf("apiVersion: v2\nname: %s\nversion: %s\nappVersion: %q\ndescription: %s chart\ntype: application\n", chart, version, appVersion, chart)},
		{"values.yaml", "image:\n  registry: docker.io\n  repository: library/nginx\n  tag: \"\"\nsidecar:\n  image: busybox:1.36\nreplicaCount: 1\n"},
		{"templates/deployment.yaml", "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: {{ .Release.Name }}\nspec:\n  replicas: {{ .Values.replicaCount }}\n" +
			"  selector:\n    matchLabels: {app: demo}\n  template:\n    metadata:\n      labels: {app: demo}\n    spec:\n      containers:\n" +
			"      - name: app\n        image: \"{{ .Values.image.registry }}/{{ .Values.image.repository }}:{{ .Values.image.tag | default .Chart.AppVersion }}\"\n" +
			"      - name: sidecar\n        image: {{ .Values.sidecar.image }}\n      - name: init\n        image: alpine:3.20\n"},
	}
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(zw)
	for _, f := range files {
		_ = tw.WriteHeader(&tar.Header{Name: chart + "/" + f.name, Mode: 0o644, Size: int64(len(f.body)), ModTime: time.Unix(0, 0), Typeflag: tar.TypeReg})
		_, _ = tw.Write([]byte(f.body))
	}
	_ = tw.Close()
	_ = zw.Close()
	return buf.Bytes()
}

// SignChart writes a provenance file the way helm package --sign does.
func SignChart(tb testing.TB, e *openpgp.Entity, chart, version string, tgz []byte) []byte {
	tb.Helper()
	sum := sha256.Sum256(tgz)
	body := fmt.Sprintf("apiVersion: v2\nappVersion: \"1.0\"\ndescription: %s chart\nname: %s\ntype: application\nversion: %s\n\n...\nfiles:\n  %s-%s.tgz: sha256:%s\n",
		chart, chart, version, chart, version, hex.EncodeToString(sum[:]))
	var out bytes.Buffer
	w, err := clearsign.Encode(&out, e.PrivateKey, &packet.Config{DefaultHash: crypto.SHA512})
	if err != nil {
		tb.Fatal(err)
	}
	_, _ = w.Write([]byte(body))
	if err := w.Close(); err != nil {
		tb.Fatal(err)
	}
	return out.Bytes()
}

const (
	helmConfigType = "application/vnd.cncf.helm.config.v1+json"
	helmChartType  = "application/vnd.cncf.helm.chart.content.v1.tar+gzip"
	helmProvType   = "application/vnd.cncf.helm.chart.provenance.v1.prov"
)

type rawManifest struct{ b []byte }

func (m rawManifest) RawManifest() ([]byte, error)        { return m.b, nil }
func (m rawManifest) MediaType() (types.MediaType, error) { return types.OCIManifestSchema1, nil }

// PushChart pushes a chart as Helm does (helm push): config, chart layer and an optional provenance layer, tagged
// with the version ("+" as "_"). It returns the manifest digest.
func (o *OCI) PushChart(repo, chart, version string, tgz, prov []byte) v1.Hash {
	o.tb.Helper()
	r, err := name.NewRepository(o.Host+"/"+repo, name.Insecure)
	if err != nil {
		o.tb.Fatal(err)
	}
	cfg := []byte(fmt.Sprintf(`{"name":%q,"version":%q,"apiVersion":"v2"}`, chart, version))
	type blob struct {
		b  []byte
		mt types.MediaType
	}
	blobs := []blob{{cfg, helmConfigType}, {tgz, helmChartType}}
	if prov != nil {
		blobs = append(blobs, blob{prov, helmProvType})
	}
	var descs []string
	for _, b := range blobs {
		l := static.NewLayer(b.b, b.mt)
		if err := remote.WriteLayer(r, l, o.opts()...); err != nil {
			o.tb.Fatal(err)
		}
		sum := sha256.Sum256(b.b)
		descs = append(descs, fmt.Sprintf(`{"mediaType":%q,"digest":"sha256:%s","size":%d}`, b.mt, hex.EncodeToString(sum[:]), len(b.b)))
	}
	m := fmt.Sprintf(`{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","config":%s,"layers":[%s]}`,
		descs[0], strings.Join(descs[1:], ","))
	tag := strings.ReplaceAll(version, "+", "_")
	if err := remote.Put(r.Tag(tag), rawManifest{[]byte(m)}, o.opts()...); err != nil {
		o.tb.Fatal(err)
	}
	sum := sha256.Sum256([]byte(m))
	return v1.Hash{Algorithm: "sha256", Hex: hex.EncodeToString(sum[:])}
}
