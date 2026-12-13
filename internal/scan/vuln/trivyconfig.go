package vuln

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/BlackWebWolf/yardlock/internal/check"
	"github.com/BlackWebWolf/yardlock/internal/core"
)

const maxChartArchive = 64 << 20

// TrivyConfigCheck renders a Helm chart with its default values and runs trivy's Kubernetes misconfiguration checks
// (the ones embedded in the binary: no network, no vulnerability database). It does not scan the images the chart
// deploys; those are oci packages of their own.
var TrivyConfigCheck = check.Descriptor{
	Name:    "trivy-config",
	Kinds:   []check.Kind{check.KindMisconfiguration},
	Formats: []core.Format{core.FormatHelm},
	Settings: []check.Setting{
		{Key: "TRIVY_BINARY", Default: "trivy", Doc: "path or PATH name of the trivy binary"},
		{Key: "TRIVY_CONFIG_FAIL_SEVERITY", Default: "none", Doc: "lowest misconfiguration severity that fails the verdict (a reject no approver can override); none disables"},
		{Key: "TRIVY_CONFIG_WARN_SEVERITY", Default: "high", Doc: "lowest misconfiguration severity that warns; none disables"},
	},
	Binaries: []string{"TRIVY_BINARY"},
	Doc:      "trivy misconfiguration scan of a Helm chart rendered with its default values (embedded checks, offline)",
	New: func(d check.Deps) (core.Scanner, error) {
		fail, err := ParseThreshold(d.Setting("TRIVY_CONFIG_FAIL_SEVERITY"))
		if err != nil {
			return nil, err
		}
		warn, err := ParseThreshold(d.Setting("TRIVY_CONFIG_WARN_SEVERITY"))
		if err != nil {
			return nil, err
		}
		return NewTrivyConfig(Config{Binary: d.Setting("TRIVY_BINARY"), Thresholds: Thresholds{Fail: fail, Warn: warn}}), nil
	},
}

type TrivyConfig struct{ cfg Config }

func NewTrivyConfig(c Config) *TrivyConfig {
	if c.Binary == "" {
		c.Binary = "trivy"
	}
	if c.Timeout <= 0 {
		c.Timeout = DefaultTimeout
	}
	if c.MaxOutput <= 0 {
		c.MaxOutput = DefaultMaxOutput
	}
	c.Thresholds = c.Thresholds.WithDefaults()
	return &TrivyConfig{c}
}

func (*TrivyConfig) Name() string { return "trivy-config" }

func (*TrivyConfig) Applies(f core.Format) bool { return f == core.FormatHelm }

func (t *TrivyConfig) Scan(ctx context.Context, a core.Artifact) (core.ScanVerdict, error) {
	start := time.Now()
	if a.Version.Ref.Format != core.FormatHelm {
		return core.ScanVerdict{}, fmt.Errorf("%w: trivy-config does not scan %s", core.ErrInvalid, a.Version.Ref.Format)
	}
	var chart *core.VersionFile
	for i, f := range a.Files {
		if strings.HasSuffix(f.Path, ".tgz") {
			chart = &a.Files[i]
		}
	}
	if chart == nil {
		return core.ScanVerdict{}, fmt.Errorf("%w: no chart archive", core.ErrInvalid)
	}
	if chart.Size > maxChartArchive {
		return core.ScanVerdict{}, fmt.Errorf("%w: chart archive is %d bytes, limit %d", core.ErrInvalid, chart.Size, maxChartArchive)
	}
	ctx, cancel := context.WithTimeout(ctx, t.cfg.Timeout)
	defer cancel()
	wd, err := WorkDir(t.cfg.TempDir)
	if err != nil {
		return core.ScanVerdict{}, err
	}
	defer func() { _ = os.RemoveAll(wd) }()
	dir := filepath.Join(wd, "chart")
	if err := os.Mkdir(dir, 0o700); err != nil {
		return core.ScanVerdict{}, err
	}
	if err := CopyFile(ctx, a, *chart, filepath.Join(dir, filepath.Base(chart.Path))); err != nil {
		return core.ScanVerdict{}, err
	}
	args := []string{"config", "--format", "json", "--quiet", "--skip-check-update", "--disable-telemetry",
		"--cache-dir", filepath.Join(wd, "cache"), dir}
	r, err := Run(ctx, t.cfg.Binary, args, CleanEnv(wd), wd, t.cfg.MaxOutput)
	if err != nil {
		return core.ScanVerdict{}, err
	}
	if r.Exit != 0 {
		return core.ScanVerdict{}, ExitError("trivy config", r)
	}
	fs, err := parseTrivyConfig(r.Stdout)
	if err != nil {
		return core.ScanVerdict{}, err
	}
	SortFindings(fs)
	v := core.ScanVerdict{Scanner: "trivy-config", Status: t.cfg.Thresholds.Status(fs), Findings: fs, StartedAt: start, FinishedAt: time.Now()}
	v.Summary = fmt.Sprintf("trivy-config: %d misconfigurations", len(fs))
	if len(fs) == 0 {
		v.Summary = "trivy-config: no misconfigurations in the rendered chart"
	}
	return v, nil
}

func parseTrivyConfig(out []byte) ([]core.Finding, error) {
	var doc struct {
		Results []struct {
			Target            string `json:"Target"`
			Misconfigurations []struct {
				ID         string `json:"ID"`
				Title      string `json:"Title"`
				Message    string `json:"Message"`
				Resolution string `json:"Resolution"`
				Severity   string `json:"Severity"`
				PrimaryURL string `json:"PrimaryURL"`
				Status     string `json:"Status"`
				Cause      struct {
					Resource string `json:"Resource"`
				} `json:"CauseMetadata"`
			} `json:"Misconfigurations"`
		} `json:"Results"`
	}
	if err := json.Unmarshal(out, &doc); err != nil {
		return nil, fmt.Errorf("%w: trivy config output: %v", core.ErrInvalid, err)
	}
	var fs []core.Finding
	for _, res := range doc.Results {
		for _, m := range res.Misconfigurations {
			if m.Status != "" && m.Status != "FAIL" {
				continue
			}
			loc := res.Target
			if m.Cause.Resource != "" {
				loc += " (" + m.Cause.Resource + ")"
			}
			desc := m.Message
			if m.Resolution != "" {
				desc += " Fix: " + m.Resolution
			}
			fs = append(fs, core.Finding{ID: m.ID, Severity: NormalizeSeverity(ParseLevel(m.Severity)), Title: m.Title,
				Description: Trim(desc), Location: loc, URL: m.PrimaryURL})
		}
	}
	return fs, nil
}
