//go:build integration

package builtin_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/go-containerregistry/pkg/name"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/layout"
	"github.com/google/go-containerregistry/pkg/v1/remote"

	"github.com/BlackWebWolf/yardlock/internal/check"
	"github.com/BlackWebWolf/yardlock/internal/check/builtin"
	"github.com/BlackWebWolf/yardlock/internal/core"
	"github.com/BlackWebWolf/yardlock/internal/policy"
	"github.com/BlackWebWolf/yardlock/internal/scan"
)

// fromDocker exports ref from the local Docker daemon (colima) as an OCI layout; the daemon's pull cache and
// credentials avoid anonymous registry rate limits.
func fromDocker(t *testing.T, ref string) (v1.Image, error) {
	t.Helper()
	dir := t.TempDir()
	tarball := filepath.Join(dir, "image.tar")
	if out, err := exec.CommandContext(t.Context(), "docker", "pull", "-q", ref).CombinedOutput(); err != nil {
		return nil, fmt.Errorf("docker pull: %v: %s", err, out)
	}
	if out, err := exec.CommandContext(t.Context(), "docker", "image", "save", "-o", tarball, ref).CombinedOutput(); err != nil {
		return nil, fmt.Errorf("docker save: %v: %s", err, out)
	}
	if out, err := exec.CommandContext(t.Context(), "tar", "-xf", tarball, "-C", dir).CombinedOutput(); err != nil {
		return nil, fmt.Errorf("untar: %v: %s", err, out)
	}
	idx, err := layout.ImageIndexFromPath(dir)
	if err != nil {
		return nil, err
	}
	m, err := idx.IndexManifest()
	if err != nil || len(m.Manifests) == 0 {
		return nil, fmt.Errorf("docker save wrote no manifest: %v", err)
	}
	return idx.Image(m.Manifests[0].Digest)
}

// pullImage fetches ref for linux/GOARCH and returns it as a pinned OCI artifact (manifest, config, layers).
func pullImage(t *testing.T, ref string) core.Artifact {
	t.Helper()
	img, derr := fromDocker(t, ref)
	if derr != nil {
		r, err := name.ParseReference(ref)
		if err != nil {
			t.Fatal(err)
		}
		if img, err = remote.Image(r, remote.WithContext(t.Context()), remote.WithPlatform(v1.Platform{OS: "linux", Architecture: runtime.GOARCH})); err != nil {
			t.Skipf("image %s: docker: %v; registry: %v", ref, derr, err)
		}
	}
	blobs := map[core.Digest][]byte{}
	var files []core.VersionFile
	add := func(path string, b []byte, d v1.Hash, mt string) {
		blobs[core.Digest(d.String())] = b
		files = append(files, core.VersionFile{Path: path, Digest: core.Digest(d.String()), MediaType: mt, Size: int64(len(b))})
	}
	raw, _ := img.RawManifest()
	md, _ := img.Digest()
	mt, _ := img.MediaType()
	add("manifest", raw, md, string(mt))
	cfg, _ := img.RawConfigFile()
	cd, _ := img.ConfigName()
	add("config", cfg, cd, "application/vnd.oci.image.config.v1+json")
	layers, err := img.Layers()
	if err != nil {
		t.Fatal(err)
	}
	for i, l := range layers {
		rc, err := l.Compressed()
		if err != nil {
			t.Fatal(err)
		}
		b, err := io.ReadAll(rc)
		_ = rc.Close()
		if err != nil {
			t.Fatal(err)
		}
		d, _ := l.Digest()
		lmt, _ := l.MediaType()
		add(fmt.Sprintf("layer-%d", i), b, d, string(lmt))
	}
	return core.Artifact{
		Version: core.Version{ID: 1, Ref: core.PackageRef{Format: core.FormatOCI, Name: "docker.io/library/node"}, Name: md.String(),
			Digest: core.Digest(md.String()), State: core.StateQuarantined},
		Files: files,
		Open: func(_ context.Context, f core.VersionFile) (io.ReadCloser, error) {
			return io.NopCloser(bytes.NewReader(blobs[f.Digest])), nil
		},
	}
}

// Swapping trivy for grype loses neither vulnerability nor end-of-life detection: with integrity, eol and grype only,
// node:14-alpine fails on vulnerabilities and is rejected for end of life in prod (examples/policy/standard.yaml).
// Needs a grype binary (YARDLOCK_TEST_GRYPE or PATH) and a database under YARDLOCK_TEST_VULN_CACHE_DIR/grype.
func TestSwapTrivyForGrype(t *testing.T) {
	bin := os.Getenv("YARDLOCK_TEST_GRYPE")
	if bin == "" {
		bin = "grype"
	}
	if _, err := exec.LookPath(bin); err != nil {
		t.Skip("grype not installed (set YARDLOCK_TEST_GRYPE)")
	}
	cache := os.Getenv("YARDLOCK_TEST_VULN_CACHE_DIR")
	if _, err := os.Stat(filepath.Join(cache, "grype")); cache == "" || err != nil {
		t.Skip("no grype database (set YARDLOCK_TEST_VULN_CACHE_DIR; `yardlock vuln-db update --scanners grype`)")
	}
	art := pullImage(t, "docker.io/library/node:14-alpine")
	reg := builtin.Registry()
	names := []string{"integrity", "eol", "grype"}
	run := func(settings map[string]string) core.ScanVerdict {
		t.Helper()
		settings["VULN_CACHE_DIR"], settings["GRYPE_BINARY"], settings["GRYPE_DB_MAX_AGE"] = cache, bin, "0"
		ss, err := reg.Build(names, check.Deps{Setting: func(k string) string { return settings[k] }})
		if err != nil {
			t.Fatal(err)
		}
		r := &scan.Runner{Scanners: ss, Timeout: 10 * time.Minute}
		return r.Run(t.Context(), art)
	}
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	eng, err := policy.Open(filepath.Join("..", "..", "..", "examples", "policy", "standard.yaml"), policy.Options{
		VerifyScan: func(v core.ScanVerdict) bool { return scan.VerifyVerdict(pub, v) == nil },
		Baseline:   func(context.Context, core.Feed, core.PackageRef) ([]string, error) { return nil, nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	evaluate := func(v core.ScanVerdict, feed string) core.Outcome {
		t.Helper()
		sv, err := scan.SignVerdict(key, art.Version.ID, art.Version.Digest, v, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		o, err := eng.Evaluate(t.Context(), core.PolicyInput{Version: art.Version, Feed: core.Feed{Name: feed, MinReleaseAge: 7 * 24 * time.Hour},
			Scans: []core.ScanVerdict{sv}, Now: time.Now()})
		if err != nil {
			t.Fatal(err)
		}
		return o
	}

	v := run(map[string]string{})
	t.Logf("verdict %s: %s (%d findings)", v.Status, v.Summary, len(v.Findings))
	if v.Status != core.VerdictFail || !strings.Contains(v.Summary, "grype=fail") || !strings.Contains(v.Summary, "eol=warn") ||
		strings.Contains(v.Summary, "trivy") {
		t.Fatalf("verdict %s %q", v.Status, v.Summary)
	}
	var eolTitles []string
	for _, f := range v.Findings {
		if strings.HasPrefix(f.ID, "eol.") {
			eolTitles = append(eolTitles, f.Title)
		}
	}
	for _, want := range []string{"alpine 3.17 is end of life (end of life 2024-11-22)", "node 14 is end of life (end of life 2023-04-30)",
		"alpine 3.17.3 is end of life"} {
		if !slices.Contains(eolTitles, want) {
			t.Errorf("eol findings %q lack %q", eolTitles, want)
		}
	}
	o := evaluate(v, "prod")
	if o.Kind != core.OutcomeReject || !slices.Contains(o.Reasons, "a scanner reported fail") ||
		!strings.Contains(strings.Join(o.Reasons, "\n"), "vulnerability (by grype)") {
		t.Fatalf("vulnerabilities: %s %v %q", o.Kind, o.RuleIDs, o.Reasons)
	}

	// With grype's thresholds off, end of life alone still rejects in prod and sends sandbox to review.
	v = run(map[string]string{"GRYPE_FAIL_SEVERITY": "none", "GRYPE_WARN_SEVERITY": "none"})
	if v.Status != core.VerdictWarn {
		t.Fatalf("thresholds off: %s %q", v.Status, v.Summary)
	}
	if o := evaluate(v, "prod"); o.Kind != core.OutcomeReject || !slices.Contains(o.RuleIDs, policy.RuleEOL) {
		t.Fatalf("eol in prod: %s %v %q", o.Kind, o.RuleIDs, o.Reasons)
	}
	if o := evaluate(v, "sandbox"); o.Kind != core.OutcomeNeedsReview {
		t.Fatalf("eol in sandbox: %s %v", o.Kind, o.RuleIDs)
	}
}
