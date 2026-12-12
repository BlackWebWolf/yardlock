package vuln

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/BlackWebWolf/yardlock/internal/core"
)

func goArtifact() core.Artifact {
	return artifact(map[string][]byte{"v0.3.0.zip": []byte("zip"), "v0.3.0.mod": []byte("module golang.org/x/text\n")}, core.FormatGo, "golang.org/x/text", "v0.3.0")
}

func TestOSVGoModule(t *testing.T) {
	o, _ := NewOSV(cfg(t, fake(t, "fake-args.sh")))
	if !o.Applies(core.FormatGo) {
		t.Fatal("osv does not apply to go")
	}
	_, err := o.Scan(t.Context(), goArtifact())
	for _, want := range []string{"scan source --no-call-analysis=go --format json", "--offline"} {
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("osv error lacks %q: %v", want, err)
		}
	}
	dir := t.TempDir()
	if err := WriteSelfGoMod(dir, "golang.org/x/text", "v0.3.0"); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(filepath.Join(dir, "go.mod"))
	if string(b) != "module yardlock-self\n\nrequire golang.org/x/text v0.3.0\n" {
		t.Fatalf("go.mod %q", b)
	}
	if err := WriteSelfGoMod(dir, "x\nreplace y", "v1.0.0"); !errors.Is(err, core.ErrInvalid) {
		t.Fatalf("injection: %v", err)
	}
}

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

type entry struct {
	name, body string
	typ        byte
}

func tgz(t *testing.T, entries ...entry) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for _, e := range entries {
		typ := e.typ
		if typ == 0 {
			typ = tar.TypeReg
		}
		h := &tar.Header{Name: e.name, Typeflag: typ, Mode: 0o644, Size: int64(len(e.body))}
		if typ != tar.TypeReg {
			h.Size = 0
			h.Linkname = e.body
		}
		if err := tw.WriteHeader(h); err != nil {
			t.Fatal(err)
		}
		if typ == tar.TypeReg {
			if _, err := tw.Write([]byte(e.body)); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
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

func npmArtifact(t *testing.T) core.Artifact {
	t.Helper()
	pkg := tgz(t, entry{name: "package/package.json", body: `{"name":"lodash","version":"4.17.4"}`})
	return artifact(map[string][]byte{"lodash-4.17.4.tgz": pkg}, core.FormatNPM, "lodash", "4.17.4")
}

func cfg(t *testing.T, bin string) Config {
	t.Helper()
	return Config{Binary: bin, CacheDir: t.TempDir(), TempDir: t.TempDir(), Timeout: 10 * time.Second}
}

func TestParseTrivyCritical(t *testing.T) {
	fs, err := parseTrivy(fixture(t, "trivy_critical.json"))
	if err != nil {
		t.Fatal(err)
	}
	if len(fs) != 3 {
		t.Fatalf("findings = %d", len(fs))
	}
	f := fs[0]
	if f.ID != "CVE-2019-10744" || f.Severity != core.SeverityCritical || f.FixedIn != "4.17.12" ||
		f.URL != "https://avd.aquasec.com/nvd/cve-2019-10744" || f.Location != "self/package-lock.json" ||
		!strings.HasPrefix(f.Title, "lodash@4.17.4: ") {
		t.Fatalf("unexpected finding %+v", f)
	}
	if fs[2].Severity != core.SeverityMedium || fs[2].URL != "https://nvd.nist.gov/vuln/detail/CVE-2018-3721" {
		t.Fatalf("unexpected last finding %+v", fs[2])
	}
	if got := (Thresholds{}).Status(fs); got != core.VerdictFail {
		t.Fatalf("status = %s", got)
	}
}

func TestParseTrivyCleanAndGarbage(t *testing.T) {
	fs, err := parseTrivy(fixture(t, "trivy_clean.json"))
	if err != nil || len(fs) != 0 {
		t.Fatalf("clean: %v %v", fs, err)
	}
	if _, err := parseTrivy([]byte("not json")); err == nil {
		t.Fatal("garbage parsed")
	}
}

func TestParseOSV(t *testing.T) {
	fs, err := ParseOSV(fixture(t, "osv_critical.json"))
	if err != nil {
		t.Fatal(err)
	}
	if len(fs) != 3 {
		t.Fatalf("findings = %d", len(fs))
	}
	by := map[string]core.Finding{}
	for _, f := range fs {
		by[f.ID] = f
	}
	if f := by["GHSA-jf85-cpcp-j695"]; f.Severity != core.SeverityCritical || f.FixedIn != "4.17.12" ||
		f.URL != "https://nvd.nist.gov/vuln/detail/CVE-2019-10744" || !strings.HasPrefix(f.Title, "lodash@4.17.4: ") {
		t.Fatalf("critical finding %+v", f)
	}
	if f := by["GHSA-35jh-r3h4-6jhm"]; f.Severity != core.SeverityHigh {
		t.Fatalf("group-score severity %+v", f)
	}
	if f := by["GHSA-x5rq-j2xg-h7qm"]; f.Severity != core.SeverityMedium || f.URL != "https://osv.dev/GHSA-x5rq-j2xg-h7qm" {
		t.Fatalf("moderate finding %+v", f)
	}
	if fs[0].Severity != core.SeverityCritical {
		t.Fatal("not sorted by severity")
	}
}

func TestUnknownSeverityCountsAsHigh(t *testing.T) {
	b := []byte(`{"Results":[{"Target":"t","Vulnerabilities":[{"VulnerabilityID":"CVE-1","PkgName":"p","InstalledVersion":"1","Severity":"UNKNOWN"}]}]}`)
	fs, err := parseTrivy(b)
	if err != nil {
		t.Fatal(err)
	}
	if fs[0].Severity != core.SeverityHigh {
		t.Fatalf("severity = %s", fs[0].Severity)
	}
	if got := (Thresholds{}).Status(fs); got != core.VerdictWarn {
		t.Fatalf("status = %s", got)
	}
}

func TestThresholds(t *testing.T) {
	f := func(s core.Severity) []core.Finding { return []core.Finding{{Severity: s}} }
	cases := []struct {
		name string
		th   Thresholds
		sev  core.Severity
		want core.VerdictStatus
	}{
		{"default critical", Thresholds{}, core.SeverityCritical, core.VerdictFail},
		{"default high", Thresholds{}, core.SeverityHigh, core.VerdictWarn},
		{"default medium", Thresholds{}, core.SeverityMedium, core.VerdictPass},
		{"high fails", Thresholds{Fail: core.SeverityHigh}, core.SeverityHigh, core.VerdictFail},
		{"medium warns", Thresholds{Warn: core.SeverityMedium}, core.SeverityMedium, core.VerdictWarn},
		{"warn disabled", Thresholds{Warn: core.SeverityCritical + 1}, core.SeverityHigh, core.VerdictPass},
		{"fail disabled", Thresholds{Fail: core.SeverityCritical + 1}, core.SeverityCritical, core.VerdictWarn},
	}
	for _, c := range cases {
		if got := c.th.Status(f(c.sev)); got != c.want {
			t.Errorf("%s: got %s want %s", c.name, got, c.want)
		}
	}
	if got := (Thresholds{}).Status(nil); got != core.VerdictPass {
		t.Errorf("no findings: %s", got)
	}
}

func TestTrivyScanFakeBinary(t *testing.T) {
	s, err := NewTrivy(cfg(t, fake(t, "fake-trivy.sh")))
	if err != nil {
		t.Fatal(err)
	}
	v, err := s.Scan(t.Context(), npmArtifact(t))
	if err != nil {
		t.Fatal(err)
	}
	if v.Status != core.VerdictFail || v.MaxSeverity() != core.SeverityCritical || v.Scanner != "trivy" {
		t.Fatalf("verdict %+v", v)
	}
}

func TestOSVScanFakeBinary(t *testing.T) {
	s, err := NewOSV(cfg(t, fake(t, "fake-osv.sh")))
	if err != nil {
		t.Fatal(err)
	}
	v, err := s.Scan(t.Context(), npmArtifact(t))
	if err != nil {
		t.Fatal(err)
	}
	if v.Status != core.VerdictFail || len(v.Findings) != 3 {
		t.Fatalf("verdict %+v", v)
	}
}

func TestMissingBinaryIsError(t *testing.T) {
	c := cfg(t, filepath.Join(t.TempDir(), "nope"))
	tr, _ := NewTrivy(c)
	if _, err := tr.Scan(t.Context(), npmArtifact(t)); err == nil {
		t.Fatal("trivy: missing binary was not an error")
	}
	o, _ := NewOSV(c)
	if _, err := o.Scan(t.Context(), npmArtifact(t)); err == nil {
		t.Fatal("osv: missing binary was not an error")
	}
	if err := tr.UpdateDB(t.Context()); err == nil {
		t.Fatal("update: missing binary was not an error")
	}
}

func TestTimeoutKillsProcessGroup(t *testing.T) {
	c := cfg(t, fake(t, "fake-sleep.sh"))
	c.Timeout = 300 * time.Millisecond
	s, _ := NewTrivy(c)
	start := time.Now()
	_, err := s.Scan(t.Context(), npmArtifact(t))
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err = %v", err)
	}
	if d := time.Since(start); d > 1500*time.Millisecond {
		t.Fatalf("took %s: child kept the pipe open", d)
	}
}

func TestOutputLimit(t *testing.T) {
	c := cfg(t, fake(t, "fake-flood.sh"))
	c.MaxOutput = 1 << 10
	s, _ := NewTrivy(c)
	if _, err := s.Scan(t.Context(), npmArtifact(t)); !errors.Is(err, ErrOutputTooLarge) {
		t.Fatalf("err = %v", err)
	}
}

func TestInvocation(t *testing.T) {
	c := cfg(t, fake(t, "fake-args.sh"))
	c.CacheDir = "/cache/db"
	tr, _ := NewTrivy(c)
	_, err := tr.Scan(t.Context(), npmArtifact(t))
	if err == nil {
		t.Fatal("non-zero exit was not an error")
	}
	for _, want := range []string{"fs --format json", "--skip-db-update", "--offline-scan", "--cache-dir /cache/db", "status 3"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("trivy error lacks %q: %v", want, err)
		}
	}
	if strings.Contains(err.Error(), "AWS_") || strings.Contains(err.Error(), "USER=") {
		t.Errorf("environment not clean: %v", err)
	}
	o, _ := NewOSV(c)
	_, err = o.Scan(t.Context(), npmArtifact(t))
	for _, want := range []string{"scan source --format json", "--offline", "OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY=/cache/db"} {
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("osv error lacks %q: %v", want, err)
		}
	}
}

func TestConfigRequiresCacheDir(t *testing.T) {
	if _, err := NewTrivy(Config{}); !errors.Is(err, core.ErrInvalid) {
		t.Fatalf("err = %v", err)
	}
	if _, err := NewOSV(Config{}); !errors.Is(err, core.ErrInvalid) {
		t.Fatalf("err = %v", err)
	}
}

func TestApplies(t *testing.T) {
	tr, _ := NewTrivy(Config{CacheDir: "x"})
	o, _ := NewOSV(Config{CacheDir: "x"})
	if !tr.Applies(core.FormatOCI) || !tr.Applies(core.FormatNPM) || tr.Applies(core.FormatTerraform) {
		t.Error("trivy Applies")
	}
	if !o.Applies(core.FormatNPM) || o.Applies(core.FormatOCI) {
		t.Error("osv Applies")
	}
}

func TestUntarRejectsHostileArchives(t *testing.T) {
	cases := map[string][]byte{
		"traversal": tgz(t, entry{name: "package/../../evil", body: "x"}),
		"absolute":  tgz(t, entry{name: "/etc/evil", body: "x"}),
		"too big":   tgz(t, entry{name: "package/big", body: strings.Repeat("a", 4096)}),
	}
	for name, b := range cases {
		if err := untar(bytes.NewReader(b), t.TempDir(), 1024); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestUntarSkipsLinks(t *testing.T) {
	dst := t.TempDir()
	b := tgz(t, entry{name: "package/link", body: "/etc/passwd", typ: tar.TypeSymlink}, entry{name: "package/ok.txt", body: "hi"})
	if err := untar(bytes.NewReader(b), dst, 1<<20); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(filepath.Join(dst, "package", "link")); err == nil {
		t.Error("symlink extracted")
	}
	if _, err := os.Stat(filepath.Join(dst, "package", "ok.txt")); err != nil {
		t.Error(err)
	}
}

func TestStageNPMWritesSelfLock(t *testing.T) {
	dir := t.TempDir()
	if err := StageNPM(t.Context(), npmArtifact(t), dir, 1<<20); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(filepath.Join(dir, "self", "package-lock.json"))
	if err != nil || !strings.Contains(string(b), `"node_modules/lodash":{"version":"4.17.4"}`) {
		t.Fatalf("lock = %s, %v", b, err)
	}
}

func TestStageOCILayout(t *testing.T) {
	manifest := []byte(`{"schemaVersion":2}`)
	layer := []byte("layer")
	a := core.Artifact{Version: core.Version{Ref: core.PackageRef{Format: core.FormatOCI, Name: "alpine"}, Name: "sha256:aa11"}}
	blobs := map[string][]byte{"sha256:aa11": manifest, "sha256:bb22": layer}
	a.Files = []core.VersionFile{
		{Path: "manifest", Digest: "sha256:aa11", MediaType: "application/vnd.oci.image.manifest.v1+json", Size: int64(len(manifest))},
		{Path: "layer", Digest: "sha256:bb22", MediaType: "application/vnd.oci.image.layer.v1.tar+gzip", Size: int64(len(layer))},
	}
	a.Open = func(_ context.Context, f core.VersionFile) (io.ReadCloser, error) {
		return io.NopCloser(bytes.NewReader(blobs[string(f.Digest)])), nil
	}
	dir := t.TempDir()
	if err := StageOCI(t.Context(), a, dir); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{"oci-layout", "index.json", "blobs/sha256/aa11", "blobs/sha256/bb22"} {
		if _, err := os.Stat(filepath.Join(dir, p)); err != nil {
			t.Errorf("%s: %v", p, err)
		}
	}
	idx, _ := os.ReadFile(filepath.Join(dir, "index.json"))
	if !strings.Contains(string(idx), `"digest":"sha256:aa11"`) {
		t.Errorf("index = %s", idx)
	}

	a.Files[1].Digest = "sha256:../../x"
	if err := StageOCI(t.Context(), a, t.TempDir()); err == nil {
		t.Error("hostile digest accepted")
	}
	a.Files[1].Digest = "sha256:bb22"
	a.Version.Name = "sha256:missing"
	if err := StageOCI(t.Context(), a, t.TempDir()); err == nil {
		t.Error("missing manifest accepted")
	}
}

// A multi-arch index lists the blobs of every child, so layers shared between platforms
// appear more than once; concurrent scans of images sharing layers must not collide either.
func TestStageOCISharedLayersConcurrent(t *testing.T) {
	blobs := map[string][]byte{
		"sha256:idx1": []byte(`{"schemaVersion":2,"manifests":[]}`),
		"sha256:idx2": []byte(`{"schemaVersion":2,"manifests":[{}]}`),
		"sha256:m1":   []byte(`{"schemaVersion":2}`),
		"sha256:m2":   []byte(`{"schemaVersion":2,"x":1}`),
		"sha256:cfg":  []byte("{}"),
		"sha256:base": bytes.Repeat([]byte("b"), 1<<16),
	}
	image := func(index string) core.Artifact {
		a := core.Artifact{Version: core.Version{Ref: core.PackageRef{Format: core.FormatOCI, Name: "ghcr.io/kyverno/kyverno"}, Name: index}}
		for _, d := range []string{index, "sha256:m1", "sha256:cfg", "sha256:base", "sha256:m2", "sha256:cfg", "sha256:base"} {
			a.Files = append(a.Files, core.VersionFile{Path: d, Digest: core.Digest(d), Size: int64(len(blobs[d]))})
		}
		a.Open = func(_ context.Context, f core.VersionFile) (io.ReadCloser, error) {
			return io.NopCloser(bytes.NewReader(blobs[string(f.Digest)])), nil
		}
		return a
	}
	tmp := t.TempDir()
	shared := t.TempDir()
	var wg sync.WaitGroup
	errs := make(chan error, 16)
	for i := range 8 {
		a := image([]string{"sha256:idx1", "sha256:idx2"}[i%2])
		wg.Go(func() {
			wd, err := WorkDir(tmp)
			if err == nil {
				err = StageOCI(t.Context(), a, filepath.Join(wd, "image"))
			}
			errs <- err
		})
		wg.Go(func() { errs <- StageOCI(t.Context(), a, shared) })
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Error(err)
		}
	}
	got, err := os.ReadFile(filepath.Join(shared, "blobs", "sha256", "base"))
	if err != nil || !bytes.Equal(got, blobs["sha256:base"]) {
		t.Errorf("shared blob = %d bytes, %v", len(got), err)
	}
	ents, _ := os.ReadDir(filepath.Join(shared, "blobs", "sha256"))
	for _, e := range ents {
		if strings.HasPrefix(e.Name(), ".partial-") {
			t.Errorf("leftover temp file %s", e.Name())
		}
	}
}
