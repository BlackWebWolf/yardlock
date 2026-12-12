package eol

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/BlackWebWolf/yardlock/internal/check"
	"github.com/BlackWebWolf/yardlock/internal/core"
)

type file struct {
	name, body string
	link       bool
}

type blobSet struct {
	blobs map[string][]byte
	files []core.VersionFile
}

func (im *blobSet) add(b []byte, mt string) string {
	h := sha256.Sum256(b)
	d := "sha256:" + hex.EncodeToString(h[:])
	if im.blobs == nil {
		im.blobs = map[string][]byte{}
	}
	im.blobs[d] = b
	im.files = append(im.files, core.VersionFile{Path: d, Digest: core.Digest(d), MediaType: mt, Size: int64(len(b))})
	return d
}

func layer(t *testing.T, compress bool, fs ...file) []byte {
	t.Helper()
	var buf bytes.Buffer
	var w io.Writer = &buf
	var gz *gzip.Writer
	if compress {
		gz = gzip.NewWriter(&buf)
		w = gz
	}
	tw := tar.NewWriter(w)
	for _, f := range fs {
		h := &tar.Header{Name: f.name, Mode: 0o644, Typeflag: tar.TypeReg, Size: int64(len(f.body))}
		if f.link {
			h.Typeflag, h.Linkname, h.Size = tar.TypeSymlink, f.body, 0
		}
		if err := tw.WriteHeader(h); err != nil {
			t.Fatal(err)
		}
		if !f.link {
			_, _ = tw.Write([]byte(f.body))
		}
	}
	_ = tw.Close()
	if gz != nil {
		_ = gz.Close()
	}
	return buf.Bytes()
}

// build returns an artifact for an image whose layers are given bottom first; index wraps it in an image index.
func build(t *testing.T, env []string, index bool, layers ...[]byte) core.Artifact {
	t.Helper()
	im := &blobSet{}
	cfg, _ := json.Marshal(map[string]any{"config": map[string]any{"Env": env}})
	cd := im.add(cfg, "application/vnd.oci.image.config.v1+json")
	var ls []map[string]string
	for _, l := range layers {
		ls = append(ls, map[string]string{"mediaType": "application/vnd.oci.image.layer.v1.tar+gzip", "digest": im.add(l, "layer")})
	}
	m, _ := json.Marshal(map[string]any{"schemaVersion": 2, "config": map[string]string{"digest": cd}, "layers": ls})
	top := im.add(m, "application/vnd.oci.image.manifest.v1+json")
	if index {
		idx, _ := json.Marshal(map[string]any{"schemaVersion": 2, "manifests": []map[string]string{
			{"digest": "sha256:absent"}, {"digest": top}}})
		top = im.add(idx, "application/vnd.oci.image.index.v1+json")
	}
	return core.Artifact{
		Version: core.Version{Ref: core.PackageRef{Format: core.FormatOCI, Name: "docker.io/library/node"}, Name: top},
		Files:   im.files,
		Open: func(_ context.Context, f core.VersionFile) (io.ReadCloser, error) {
			return io.NopCloser(bytes.NewReader(im.blobs[string(f.Digest)])), nil
		},
	}
}

func scan(t *testing.T, a core.Artifact) core.ScanVerdict {
	t.Helper()
	s, err := Check.New(Check.Resolve(check.Deps{}))
	if err != nil {
		t.Fatal(err)
	}
	s.(*Scanner).Now = func() time.Time { return at }
	v, err := s.Scan(t.Context(), a)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func TestCheckFromTableWithoutVulnScanner(t *testing.T) {
	alpine := layer(t, true, file{name: "etc/os-release", body: "NAME=\"Alpine Linux\"\nID=alpine\nVERSION_ID=3.17.3\n"})
	app := layer(t, true, file{name: "usr/local/bin/node", body: "\x7fELF"})
	v := scan(t, build(t, []string{"PATH=/usr/bin", "NODE_VERSION=14.21.3"}, false, alpine, app))
	if v.Status != core.VerdictWarn || len(v.Findings) != 2 {
		t.Fatalf("verdict %+v", v)
	}
	if f := v.Findings[0]; f.ID != FindingOS || f.Title != "alpine 3.17 is end of life (end of life 2024-11-22)" ||
		f.Location != "docker.io/library/node" || !strings.Contains(f.Description, "retrieved 2026-12-12") ||
		f.URL != "https://endoflife.date/alpine-linux" {
		t.Fatalf("os finding %+v", f)
	}
	if v.Findings[1].ID != FindingRuntime || !strings.Contains(v.Summary, "node 14 is end of life") {
		t.Fatalf("runtime %+v %q", v.Findings[1], v.Summary)
	}
}

func TestCheckDistros(t *testing.T) {
	cases := []struct {
		name   string
		layers [][]byte
		want   string
	}{
		{"debian symlinked os-release", [][]byte{layer(t, true,
			file{name: "./etc/os-release", body: "../usr/lib/os-release", link: true},
			file{name: "./usr/lib/os-release", body: "ID=debian\nVERSION_ID=\"10\"\n"})}, "debian 10 is end of life (end of life 2024-06-30)"},
		{"ubuntu uncompressed layer", [][]byte{layer(t, false, file{name: "etc/os-release", body: "ID=ubuntu\nVERSION_ID=\"18.04\"\n"})},
			"ubuntu 18.04 is end of life"},
		{"ubi", [][]byte{layer(t, true, file{name: "etc/os-release", body: "ID=\"rhel\"\nVERSION_ID=\"7.9\"\n"})}, "rhel 7 is end of life"},
		{"amazon linux 2", [][]byte{layer(t, true, file{name: "etc/os-release", body: "ID=\"amzn\"\nVERSION_ID=\"2\"\n"})}, "amzn 2 is end of life"},
		{"upper layer wins", [][]byte{
			layer(t, true, file{name: "etc/os-release", body: "ID=debian\nVERSION_ID=12\n"}),
			layer(t, true, file{name: "etc/os-release", body: "ID=debian\nVERSION_ID=9\n"})}, "debian 9 is end of life"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			v := scan(t, build(t, nil, false, c.layers...))
			if v.Status != core.VerdictWarn || len(v.Findings) != 1 || !strings.HasPrefix(v.Findings[0].Title, c.want) {
				t.Fatalf("verdict %s %+v", v.Status, v.Findings)
			}
		})
	}
}

func TestCheckPasses(t *testing.T) {
	current := layer(t, true, file{name: "etc/os-release", body: "ID=alpine\nVERSION_ID=3.23.0\n"})
	v := scan(t, build(t, []string{"NODE_VERSION=24.1.0"}, true, current))
	if v.Status != core.VerdictPass || len(v.Findings) != 0 || v.Summary != "eol: alpine 3.23.0 not end of life" {
		t.Fatalf("verdict %+v", v)
	}
	deleted := layer(t, true, file{name: "etc/.wh.os-release"})
	old := layer(t, true, file{name: "etc/os-release", body: "ID=debian\nVERSION_ID=8\n"})
	v = scan(t, build(t, nil, false, old, deleted))
	if v.Status != core.VerdictPass || !strings.Contains(v.Summary, "not identified") {
		t.Fatalf("whiteout ignored: %+v", v)
	}
	v = scan(t, build(t, nil, false, layer(t, true, file{name: "bin/app", body: "x"})))
	if v.Status != core.VerdictPass || !strings.Contains(v.Summary, "not identified") {
		t.Fatalf("scratch image: %+v", v)
	}
}

func TestCheckRejectsBrokenArtifacts(t *testing.T) {
	a := build(t, nil, false, layer(t, true, file{name: "etc/os-release", body: "ID=alpine"}))
	a.Version.Name = "sha256:missing"
	s := &Scanner{Now: func() time.Time { return at }}
	if _, err := s.Scan(t.Context(), a); err == nil {
		t.Fatal("missing manifest accepted")
	}
	a = build(t, nil, false, []byte("not a tar"))
	if _, err := s.Scan(t.Context(), a); err == nil {
		t.Fatal("garbage layer accepted")
	}
	a.Version.Ref.Format = core.FormatNPM
	if _, err := s.Scan(t.Context(), a); err == nil {
		t.Fatal("npm scanned")
	}
}

func TestDistroTable(t *testing.T) {
	for _, c := range []struct {
		id, version string
		eol         bool
	}{
		{"debian", "12", false}, {"debian", "10", true}, {"ubuntu", "24.04", false}, {"ubuntu", "20.04", true},
		{"alpine", "3.22.1", false}, {"alpine", "3.20.3", true}, {"rhel", "9.4", false}, {"rhel", "7.9", true},
		{"amzn", "2023", false}, {"amzn", "2", true}, {"fedora", "30", false}, {"debian", "", false},
	} {
		if _, ok := Distro(c.id, c.version, "x", at); ok != c.eol {
			t.Errorf("%s %s: eol %v", c.id, c.version, ok)
		}
	}
	if fmt.Sprint(data.Products["debian"].Retrieved) != "2026-12-12" {
		t.Error("OS products must carry their retrieval date")
	}
}
