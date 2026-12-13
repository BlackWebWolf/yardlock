package external

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/BlackWebWolf/yardlock/internal/check"
	"github.com/BlackWebWolf/yardlock/internal/core"
	"github.com/BlackWebWolf/yardlock/internal/scan/grype"
	"github.com/BlackWebWolf/yardlock/internal/scan/vuln"
)

// grype_npm.sarif and grype_npm.cdx.json are real grype 0.122.1 outputs of the same lodash 4.17.4 scan as
// ../grype/testdata/grype_npm_critical.json; osv_npm.json is osv-scanner output.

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
	_ = tw.WriteHeader(&tar.Header{Name: "package/package.json", Mode: 0o644, Size: int64(len(body)), Typeflag: tar.TypeReg})
	_, _ = tw.Write([]byte(body))
	_ = tw.Close()
	_ = gz.Close()
	b := buf.Bytes()
	return core.Artifact{
		Version: core.Version{Ref: core.PackageRef{Format: core.FormatNPM, Name: "lodash"}, Name: "4.17.4"},
		Files:   []core.VersionFile{{Path: "lodash-4.17.4.tgz", Digest: "sha256:aa", Size: int64(len(b))}},
		Open: func(context.Context, core.VersionFile) (io.ReadCloser, error) {
			return io.NopCloser(bytes.NewReader(b)), nil
		},
	}
}

func build(t *testing.T, yaml string, getenv func(string) string) map[string]core.Scanner {
	t.Helper()
	ds, err := Load([]byte(yaml))
	if err != nil {
		t.Fatal(err)
	}
	reg, err := check.New(ds...)
	if err != nil {
		t.Fatal(err)
	}
	ss, err := reg.Build(reg.Names(), check.Deps{Getenv: getenv})
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]core.Scanner{}
	for _, s := range ss {
		s.(*Scanner).TempDir = t.TempDir()
		out[s.Name()] = s
	}
	return out
}

type key struct {
	id, fixed string
	sev       core.Severity
}

func keys(fs []core.Finding, trim string) []key {
	out := make([]key, 0, len(fs))
	for _, f := range fs {
		out = append(out, key{strings.TrimSuffix(f.ID, trim), f.FixedIn, f.Severity})
	}
	slices.SortFunc(out, func(a, b key) int { return strings.Compare(a.id, b.id) })
	return out
}

func TestParseSARIF(t *testing.T) {
	fs, err := parse(OutputSARIF, fixture(t, "grype_npm.sarif"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(fs) != 9 {
		t.Fatalf("findings %d", len(fs))
	}
	f := fs[0]
	if f.ID != "GHSA-jf85-cpcp-j695-lodash" || f.Severity != core.SeverityCritical || f.Location != "self/package-lock.json" ||
		f.URL != "https://github.com/advisories/GHSA-jf85-cpcp-j695" || !strings.Contains(f.Title, "GHSA-jf85-cpcp-j695") {
		t.Fatalf("finding %+v", f)
	}
	doc := `{"version":"2.1.0","runs":[{"tool":{"driver":{"rules":[]}},"results":[
		{"ruleId":"a","level":"error","message":{"text":"x"}},
		{"ruleId":"b","message":{"text":"default level"}},
		{"ruleId":"c","level":"error","message":{"text":"s"},"suppressions":[{"kind":"external"}]}]}]}`
	fs, err = parse(OutputSARIF, []byte(doc), severities{"error": core.SeverityCritical})
	if err != nil || len(fs) != 2 || fs[0].Severity != core.SeverityCritical || fs[1].Severity != core.SeverityMedium {
		t.Fatalf("levels: %+v %v", fs, err)
	}
	if _, err := parse(OutputSARIF, []byte(`{"version":"2.0.0","runs":[]}`), nil); err == nil {
		t.Fatal("sarif 2.0.0 accepted")
	}
}

func TestParseCycloneDX(t *testing.T) {
	fs, err := parse(OutputCycloneDX, fixture(t, "grype_npm.cdx.json"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(fs) != 9 || fs[0].ID != "GHSA-jf85-cpcp-j695" || fs[0].FixedIn != "4.17.12" || fs[0].Location != "lodash@4.17.4" ||
		fs[0].Severity != core.SeverityCritical {
		t.Fatalf("findings %+v", fs[0])
	}
	vex := `{"bomFormat":"CycloneDX","vulnerabilities":[
		{"id":"CVE-1","ratings":[{"severity":"low"},{"severity":"high"}]},
		{"id":"CVE-2","ratings":[{"severity":"critical"}],"analysis":{"state":"not_affected"}},
		{"id":"CVE-3","ratings":[{"severity":"severe"}]}]}`
	fs, err = parse(OutputCycloneDX, []byte(vex), severities{"severe": core.SeverityCritical})
	if err != nil || len(fs) != 2 || fs[0].ID != "CVE-3" || fs[0].Severity != core.SeverityCritical || fs[1].Severity != core.SeverityHigh {
		t.Fatalf("vex: %+v %v", fs, err)
	}
	if _, err := parse(OutputCycloneDX, []byte(`{"bomFormat":"SPDX"}`), nil); err == nil {
		t.Fatal("non-CycloneDX accepted")
	}
}

func TestParseOSV(t *testing.T) {
	fs, err := parse(OutputOSV, fixture(t, "osv_npm.json"), nil)
	if err != nil || len(fs) != 3 || fs[0].Severity != core.SeverityCritical {
		t.Fatalf("osv-scanner: %+v %v", fs, err)
	}
	recs := `[{"id":"GHSA-x","summary":"bad","database_specific":{"severity":"MODERATE"},
		"affected":[{"package":{"name":"lodash"},"ranges":[{"events":[{"introduced":"0"},{"fixed":"4.17.21"}]}]}]}]`
	fs, err = parse(OutputOSV, []byte(recs), nil)
	if err != nil || len(fs) != 1 || fs[0].Severity != core.SeverityMedium || fs[0].FixedIn != "4.17.21" || fs[0].Location != "lodash" {
		t.Fatalf("records: %+v %v", fs, err)
	}
	if fs, err := parse(OutputOSV, []byte(`{"vulns":[{"id":"OSV-1"}]}`), nil); err != nil || fs[0].Severity != core.SeverityHigh {
		t.Fatalf("vulns object: %+v %v", fs, err)
	}
}

// The example config runs grype through the adapter; its findings and verdict match the built-in grype check.
func TestEquivalenceWithGrype(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("..", "..", "..", "examples", "checks", "external.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	ss := build(t, strings.ReplaceAll(string(b), "/usr/local/bin/grype", fake(t, "fake-tool.sh")), os.Getenv)
	native, err := grype.New(vuln.Config{Binary: fake(t, "../../../grype/testdata/fakebin/fake-grype.sh"), CacheDir: t.TempDir(),
		TempDir: t.TempDir()}, 0)
	if err != nil {
		t.Fatal(err)
	}
	want, err := native.Scan(t.Context(), npmArtifact(t))
	if err != nil {
		t.Fatal(err)
	}
	vex, err := ss["grype-vex"].Scan(t.Context(), npmArtifact(t))
	if err != nil {
		t.Fatal(err)
	}
	if vex.Status != want.Status || fmt.Sprint(keys(vex.Findings, "")) != fmt.Sprint(keys(want.Findings, "")) {
		t.Fatalf("cyclonedx differs:\n%v %v\n%v %v", vex.Status, keys(vex.Findings, ""), want.Status, keys(want.Findings, ""))
	}
	sarif, err := ss["grype-sarif"].Scan(t.Context(), npmArtifact(t))
	if err != nil {
		t.Fatal(err)
	}
	ids := func(ks []key) (out []string) {
		for _, k := range ks {
			out = append(out, k.id)
		}
		return out
	}
	if sarif.Status != want.Status || !slices.Equal(ids(keys(sarif.Findings, "-lodash")), ids(keys(want.Findings, ""))) {
		t.Fatalf("sarif differs: %s %v", sarif.Status, ids(keys(sarif.Findings, "-lodash")))
	}
}

func TestSandbox(t *testing.T) {
	cfg := fmt.Sprintf(`checks:
  - {name: offline, kinds: [license], formats: [npm], command: %[1]s, output: sarif, args: ["--in", "{dir}", "{file}", "{name}@{version}", "{format}"], env: [ACME_TOKEN], set_env: {ACME_MODE: strict}}
  - {name: online, kinds: [license], formats: [npm], command: %[1]s, output: sarif, network: true}
  - {name: tolerant, kinds: [license], formats: [npm], command: %[1]s, output: sarif, exit_codes: [0, 3]}
`, fake(t, "fake-args.sh"))
	env := map[string]string{"ACME_TOKEN": "t0k", "AWS_SECRET_ACCESS_KEY": "nope", "YARDLOCK_SCAN_KEY_FILE": "/k"}
	ss := build(t, cfg, func(k string) string { return env[k] })
	_, err := ss["offline"].Scan(t.Context(), npmArtifact(t))
	if err == nil {
		t.Fatal("exit 3 was not an error")
	}
	msg := err.Error()
	for _, want := range []string{"/artifact ", "/package.tgz lodash@4.17.4 npm", "ACME_TOKEN=t0k", "ACME_MODE=strict",
		"HTTPS_PROXY=http://127.0.0.1:9", "PATH=/usr/bin:/bin", "status 3"} {
		if !strings.Contains(msg, want) {
			t.Errorf("error lacks %q: %s", want, msg)
		}
	}
	for _, leak := range []string{"AWS_SECRET", "YARDLOCK_", "USER="} {
		if strings.Contains(msg, leak) {
			t.Errorf("environment leaks %s: %s", leak, msg)
		}
	}
	if _, err := ss["online"].Scan(t.Context(), npmArtifact(t)); err == nil || strings.Contains(err.Error(), "PROXY") {
		t.Errorf("network: true still sets proxies: %v", err)
	}
	if _, err := ss["tolerant"].Scan(t.Context(), npmArtifact(t)); err == nil || !strings.Contains(err.Error(), "sarif output") {
		t.Errorf("accepted exit code must reach the parser: %v", err)
	}
	if _, err := ss["offline"].Scan(t.Context(), core.Artifact{Version: core.Version{Ref: core.PackageRef{Format: core.FormatOCI}}}); err == nil {
		t.Error("scanned a format it does not declare")
	}
}

func TestTimeout(t *testing.T) {
	ss := build(t, fmt.Sprintf("checks:\n  - {name: slow, kinds: [license], formats: [npm], command: %s, output: osv, timeout: 300ms}\n",
		fake(t, "fake-sleep.sh")), os.Getenv)
	start := time.Now()
	_, err := ss["slow"].Scan(t.Context(), npmArtifact(t))
	if !errors.Is(err, context.DeadlineExceeded) || time.Since(start) > 2*time.Second {
		t.Fatalf("err %v after %s", err, time.Since(start))
	}
}

func TestLoadValidation(t *testing.T) {
	ok := "name: x, kinds: [license], formats: [npm], command: sh, output: sarif"
	cases := []struct{ entry, want string }{
		{"name: x, kinds: [license], formats: [npm], command: sh, output: spdx", `output "spdx"`},
		{ok + ", args: ['{path}']", "unknown placeholder {path}"},
		{ok + ", env: [YARDLOCK_SCAN_KEY_FILE]", "not allowed"},
		{ok + ", set_env: {PATH: /tmp}", "not allowed"},
		{ok + ", timeout: soon", `timeout "soon"`},
		{ok + ", severity: {error: severe}", "severity.error"},
		{ok + ", thresholds: {fail: severe}", "thresholds"},
		{ok + ", shell: true", "field shell not found"},
		{"name: x, formats: [npm], command: sh, output: sarif", "kinds is required"},
		{"name: x, kinds: [license], formats: [pypi], command: sh, output: sarif", `unknown format "pypi"`},
		{"name: x, kinds: [license], formats: [npm], output: sarif", "command is required"},
	}
	for _, c := range cases {
		_, err := Load([]byte("checks:\n  - {" + c.entry + "}\n"))
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: err %v, want %q", c.entry, err, c.want)
		}
	}
	if ds, err := Load([]byte("checks:\n  - {" + ok + "}\n")); err != nil || len(ds) != 1 || ds[0].Kinds[0] != check.KindLicense {
		t.Fatalf("valid entry: %v %v", ds, err)
	}
	if ds, err := Load(nil); err != nil || len(ds) != 0 {
		t.Fatalf("empty file: %v %v", ds, err)
	}
}
