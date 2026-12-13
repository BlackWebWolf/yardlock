package grype

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/BlackWebWolf/yardlock/internal/check"
	"github.com/BlackWebWolf/yardlock/internal/core"
	"github.com/BlackWebWolf/yardlock/internal/scan/vuln"
)

// Fixtures are trimmed real grype 0.122.1 JSON (DB schema 6, 2026-12-12): lodash 4.17.4 staged like StageNPM,
// node:14-alpine (linux/arm64) as an OCI layout, and a lockfile with an unknown package.

func fixture(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func fake(t *testing.T, name string) string {
	t.Helper()
	p, err := filepath.Abs(filepath.Join("testdata", "fakebin", name))
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func npmArtifact(t *testing.T) core.Artifact {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	body := `{"name":"lodash","version":"4.17.4"}`
	if err := tw.WriteHeader(&tar.Header{Name: "package/package.json", Mode: 0o644, Size: int64(len(body)), Typeflag: tar.TypeReg}); err != nil {
		t.Fatal(err)
	}
	_, _ = tw.Write([]byte(body))
	_ = tw.Close()
	_ = gz.Close()
	files := map[string][]byte{"lodash-4.17.4.tgz": buf.Bytes()}
	return artifact(files, core.FormatNPM, "lodash", "4.17.4")
}

func ociArtifact() core.Artifact {
	files := map[string][]byte{"sha256:aa11": []byte(`{"schemaVersion":2}`)}
	a := artifact(files, core.FormatOCI, "docker.io/library/node", "sha256:aa11")
	a.Files[0].MediaType = "application/vnd.oci.image.manifest.v1+json"
	return a
}

func artifact(files map[string][]byte, format core.Format, name, version string) core.Artifact {
	a := core.Artifact{Version: core.Version{Ref: core.PackageRef{Format: format, Name: name}, Name: version}}
	for p, b := range files {
		a.Files = append(a.Files, core.VersionFile{Path: p, Size: int64(len(b)), Digest: core.Digest(p)})
	}
	a.Open = func(_ context.Context, f core.VersionFile) (io.ReadCloser, error) {
		return io.NopCloser(bytes.NewReader(files[string(f.Digest)])), nil
	}
	return a
}

func scanner(t *testing.T, bin string, th vuln.Thresholds) *Scanner {
	t.Helper()
	s, err := New(vuln.Config{Binary: bin, CacheDir: t.TempDir(), TempDir: t.TempDir(), Timeout: 10 * time.Second, Thresholds: th}, 120*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestParseNPM(t *testing.T) {
	fs, err := Parse(fixture(t, "grype_npm_critical.json"), "lodash")
	if err != nil {
		t.Fatal(err)
	}
	if len(fs) != 9 {
		t.Fatalf("findings = %d", len(fs))
	}
	f := fs[0]
	if f.ID != "GHSA-jf85-cpcp-j695" || f.Severity != core.SeverityCritical || f.FixedIn != "4.17.12" ||
		f.Location != "self/package-lock.json" || f.URL != "https://github.com/advisories/GHSA-jf85-cpcp-j695" ||
		f.Title != "lodash@4.17.4: GHSA-jf85-cpcp-j695" || f.Description == "" {
		t.Fatalf("finding %+v", f)
	}
	if fs[8].Severity != core.SeverityMedium {
		t.Fatalf("not sorted: %+v", fs[8])
	}
	if got := (vuln.Thresholds{}).Status(fs); got != core.VerdictFail {
		t.Fatalf("status %s", got)
	}
}

func TestParseOCIDistroEOL(t *testing.T) {
	fs, err := Parse(fixture(t, "grype_oci_eol.json"), "docker.io/library/node")
	if err != nil {
		t.Fatal(err)
	}
	if len(fs) != 4 || fs[0].ID != "eol.os" || fs[0].Title != "alpine 3.17.3 is end of life" || fs[0].Location != "docker.io/library/node" {
		t.Fatalf("findings %+v", fs)
	}
	if fs[1].ID != "CVE-2026-111497" || fs[1].Severity != core.SeverityCritical || fs[1].Location != "usr/local/bin/node" ||
		!strings.Contains(fs[1].FixedIn, "22.23.4") {
		t.Fatalf("finding %+v", fs[1])
	}
	v := vuln.Finish(Name, vuln.Config{Thresholds: vuln.Thresholds{Fail: core.SeverityCritical + 1, Warn: core.SeverityCritical + 1}}, time.Now(), fs[:1])
	if v.Status != core.VerdictWarn || !strings.Contains(v.Summary, "alpine 3.17.3 is end of life") {
		t.Fatalf("eol alone must warn: %s %q", v.Status, v.Summary)
	}
}

func TestParseCleanAndGarbage(t *testing.T) {
	fs, err := Parse(fixture(t, "grype_clean.json"), "x")
	if err != nil || len(fs) != 0 {
		t.Fatalf("clean: %v %v", fs, err)
	}
	if _, err := Parse([]byte("not json"), "x"); err == nil {
		t.Fatal("garbage parsed")
	}
	fs, _ = Parse([]byte(`{"matches":[{"vulnerability":{"id":"CVE-1","severity":"Negligible"}},{"vulnerability":{"id":"CVE-2","severity":"Unknown"}}]}`), "x")
	if fs[0].Severity != core.SeverityHigh || fs[1].Severity != core.SeverityInfo {
		t.Fatalf("unknown must count as high, negligible as info: %+v", fs)
	}
}

func TestScanFakeBinary(t *testing.T) {
	s := scanner(t, fake(t, "fake-grype.sh"), vuln.Thresholds{})
	v, err := s.Scan(t.Context(), npmArtifact(t))
	if err != nil {
		t.Fatal(err)
	}
	if v.Status != core.VerdictFail || v.Scanner != "grype" || len(v.Findings) != 9 {
		t.Fatalf("npm verdict %s %d", v.Status, len(v.Findings))
	}
	v, err = s.Scan(t.Context(), ociArtifact())
	if err != nil {
		t.Fatal(err)
	}
	if v.Status != core.VerdictFail || v.Findings[0].ID != "eol.os" {
		t.Fatalf("oci verdict %+v", v)
	}
	lenient := scanner(t, fake(t, "fake-grype.sh"), vuln.Thresholds{Fail: core.SeverityCritical + 1, Warn: core.SeverityCritical})
	if v, _ := lenient.Scan(t.Context(), npmArtifact(t)); v.Status != core.VerdictWarn {
		t.Fatalf("thresholds ignored: %s", v.Status)
	}
	if _, err := s.Scan(t.Context(), artifact(nil, core.FormatRaw, "x", "1")); err == nil {
		t.Fatal("raw scanned")
	}
}

func TestInvocation(t *testing.T) {
	s := scanner(t, fake(t, "fake-args.sh"), vuln.Thresholds{})
	_, err := s.Scan(t.Context(), npmArtifact(t))
	if err == nil {
		t.Fatal("non-zero exit was not an error")
	}
	for _, want := range []string{"-o json -q dir:", "GRYPE_DB_AUTO_UPDATE=false", "GRYPE_DB_CACHE_DIR=" + filepath.Join(s.cfg.CacheDir, "grype"),
		"GRYPE_DB_MAX_ALLOWED_BUILT_AGE=120h0m0s", "GRYPE_CHECK_FOR_APP_UPDATE=false", "status 3"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("scan error lacks %q: %v", want, err)
		}
	}
	if strings.Contains(err.Error(), "USER=") || strings.Contains(err.Error(), "SSL_CERT_DIR") {
		t.Errorf("environment not clean: %v", err)
	}
	if _, err := s.Scan(t.Context(), ociArtifact()); err == nil || !strings.Contains(err.Error(), "oci-dir:") {
		t.Errorf("oci target: %v", err)
	}
	err = s.UpdateDB(t.Context())
	for _, want := range []string{"db update", "SSL_CERT_DIR=/etc/ssl/certs"} {
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("update error lacks %q: %v", want, err)
		}
	}
	if err != nil && strings.Contains(err.Error(), "GRYPE_DB_AUTO_UPDATE") {
		t.Errorf("update must not disable updates: %v", err)
	}
}

func depsOf(m map[string]string) check.Deps {
	return Check.Resolve(check.Deps{Setting: func(k string) string { return m[k] }})
}

func TestDescriptor(t *testing.T) {
	if _, err := Check.New(depsOf(map[string]string{"GRYPE_DB_MAX_AGE": "soon"})); err == nil {
		t.Fatal("bad max age accepted")
	}
	if _, err := Check.New(depsOf(map[string]string{})); err == nil {
		t.Fatal("missing cache dir accepted")
	}
	sc, err := Check.New(depsOf(map[string]string{"VULN_CACHE_DIR": "/db", "GRYPE_DB_MAX_AGE": "0"}))
	if err != nil {
		t.Fatal(err)
	}
	if s := sc.(*Scanner); s.maxAge != 0 || s.cfg.Thresholds.Fail != core.SeverityCritical || s.cfg.Binary != "grype" {
		t.Fatalf("scanner %+v", s)
	}
}
