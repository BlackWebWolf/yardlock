package vuln

import (
	"bytes"
	"context"
	"io"
	"os/exec"
	"testing"

	"github.com/BlackWebWolf/yardlock/internal/core"
	"github.com/BlackWebWolf/yardlock/internal/testutil/fakeupstream"
)

func TestParseTrivyConfig(t *testing.T) {
	out := []byte(`{"Results":[{"Target":"demo-0.1.0.tgz:templates/deployment.yaml","Class":"config","Type":"helm","Misconfigurations":[
		{"ID":"KSV-0001","Title":"Can elevate its own privileges","Message":"Container 'demo' should set allowPrivilegeEscalation to false",
		 "Resolution":"Set it to false.","Severity":"MEDIUM","PrimaryURL":"https://avd.aquasec.com/misconfig/ksv-0001","Status":"FAIL",
		 "CauseMetadata":{"Resource":"Deployment/demo"}},
		{"ID":"KSV-0002","Title":"ok","Severity":"HIGH","Status":"PASS"}]}]}`)
	fs, err := parseTrivyConfig(out)
	if err != nil {
		t.Fatal(err)
	}
	if len(fs) != 1 || fs[0].ID != "KSV-0001" || fs[0].Severity != core.SeverityMedium ||
		fs[0].Location != "demo-0.1.0.tgz:templates/deployment.yaml (Deployment/demo)" || fs[0].URL == "" {
		t.Fatalf("findings %+v", fs)
	}
	if _, err := parseTrivyConfig([]byte("not json")); err == nil {
		t.Fatal("bad output accepted")
	}
}

func chartArtifact(f core.Format) core.Artifact {
	tgz := fakeupstream.ChartArchive("demo", "0.1.0", "1.25.0")
	return core.Artifact{
		Version: core.Version{Ref: core.PackageRef{Format: f, Name: "acme/demo"}, Name: "0.1.0"},
		Files:   []core.VersionFile{{Path: "demo-0.1.0.tgz", Size: int64(len(tgz)), MediaType: "application/vnd.cncf.helm.chart.content.v1.tar+gzip"}},
		Open: func(context.Context, core.VersionFile) (io.ReadCloser, error) {
			return io.NopCloser(bytes.NewReader(tgz)), nil
		},
	}
}

// TestTrivyConfigReal needs only the trivy binary: config checks are embedded, no database is read.
func TestTrivyConfigReal(t *testing.T) {
	bin, err := exec.LookPath("trivy")
	if err != nil {
		t.Skip("trivy not installed")
	}
	s := NewTrivyConfig(Config{Binary: bin, TempDir: t.TempDir()})
	if s.Applies(core.FormatOCI) || !s.Applies(core.FormatHelm) {
		t.Fatal("applies")
	}
	v, err := s.Scan(t.Context(), chartArtifact(core.FormatHelm))
	if err != nil {
		t.Fatal(err)
	}
	if len(v.Findings) == 0 || v.Status == core.VerdictError {
		t.Fatalf("verdict %s %s %+v", v.Status, v.Summary, v.Findings)
	}
	if _, err := s.Scan(t.Context(), chartArtifact(core.FormatOCI)); err == nil {
		t.Fatal("scanned an oci artifact")
	}
}

// A fail is a reject no approver can override; operator charts need RBAC the embedded checks rate critical.
func TestTrivyConfigDefaultNeverFails(t *testing.T) {
	var fail, warn string
	for _, s := range TrivyConfigCheck.Settings {
		switch s.Key {
		case "TRIVY_CONFIG_FAIL_SEVERITY":
			fail = s.Default
		case "TRIVY_CONFIG_WARN_SEVERITY":
			warn = s.Default
		}
	}
	f, err := ParseThreshold(fail)
	if err != nil {
		t.Fatal(err)
	}
	w, err := ParseThreshold(warn)
	if err != nil {
		t.Fatal(err)
	}
	crit := []core.Finding{{ID: "KSV-0041", Severity: core.SeverityCritical}}
	if got := (Thresholds{Fail: f, Warn: w}).Status(crit); got != core.VerdictWarn {
		t.Fatalf("critical misconfiguration with default thresholds = %s, want warn", got)
	}
}
