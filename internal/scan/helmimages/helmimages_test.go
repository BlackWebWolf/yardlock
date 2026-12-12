package helmimages

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"slices"
	"testing"

	"github.com/BlackWebWolf/yardlock/internal/testutil/fakeupstream"
)

func archive(t *testing.T, files map[string][]byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(zw)
	for name, b := range files {
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(b)), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		_, _ = tw.Write(b)
	}
	_ = tw.Close()
	_ = zw.Close()
	return buf.Bytes()
}

func images(refs []Ref) []string {
	var out []string
	for _, r := range refs {
		if !slices.Contains(out, r.Image) {
			out = append(out, r.Image)
		}
	}
	slices.Sort(out)
	return out
}

func TestImages(t *testing.T) {
	refs, err := Images(bytes.NewReader(fakeupstream.ChartArchive("demo", "0.1.0", "1.25.0")))
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"alpine:3.20", "busybox:1.36", "docker.io/library/nginx:1.25.0"}
	if got := images(refs); !slices.Equal(got, want) {
		t.Fatalf("images %v, want %v (refs %+v)", got, want, refs)
	}
}

func TestImagesSubchartAndDigest(t *testing.T) {
	sub := archive(t, map[string][]byte{
		"redis/Chart.yaml":  []byte("name: redis\nversion: 1.0.0\nappVersion: 7.2.4\n"),
		"redis/values.yaml": []byte("image:\n  repository: bitnami/redis\n  digest: sha256:" + string(bytes.Repeat([]byte("a"), 64)) + "\n"),
	})
	top := archive(t, map[string][]byte{
		"app/Chart.yaml":             []byte("name: app\nversion: 2.0.0\n"),
		"app/values.yaml":            []byte("workers:\n- image: ghcr.io/acme/worker:v2\n- image: \"{{ .Values.x }}\"\nimage: not-a-ref\n"),
		"app/charts/redis-1.0.0.tgz": sub,
	})
	refs, err := Images(bytes.NewReader(top))
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"bitnami/redis:7.2.4@sha256:" + string(bytes.Repeat([]byte("a"), 64)), "ghcr.io/acme/worker:v2"}
	if got := images(refs); !slices.Equal(got, want) {
		t.Fatalf("images %v, want %v", got, want)
	}
	if _, err := Images(bytes.NewReader([]byte("not gzip"))); err == nil {
		t.Fatal("bad archive accepted")
	}
}
