package config

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/BlackWebWolf/yardlock/internal/check/builtin"
)

// The chart's list of settable check settings is every declared setting except the ones it sets itself.
func TestChartScanSettingNames(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("..", "..", "deploy", "helm", "yardlock", "templates", "_helpers.tpl"))
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`define "yardlock.scanSettingNames" -}}\n([A-Z0-9_,]+)\n`).FindSubmatch(b)
	if m == nil {
		t.Fatal("yardlock.scanSettingNames not found")
	}
	var want []string
	for _, s := range builtin.Registry().Settings() {
		if s.Key != "VULN_CACHE_DIR" {
			want = append(want, s.Key)
		}
	}
	got := strings.Split(string(m[1]), ",")
	slices.Sort(got)
	if !slices.Equal(got, want) {
		t.Fatalf("chart lists %v, checks declare %v", got, want)
	}
}

// config.scan.settings and worker.extraEnv reach the scan worker and nothing else.
func TestChartScanWorkerEnv(t *testing.T) {
	ms := render(t, "-f", filepath.Join("..", "..", "deploy", "helm", "yardlock", "ci", "checks-values.yaml"))
	for _, m := range ms {
		for _, c := range append(m.Spec.Template.Spec.Containers, m.Spec.JobTemplate.Spec.Template.Spec.Containers...) {
			env := map[string]string{}
			for _, e := range c.Env {
				env[e.Name] = e.Value
			}
			_, cfg := env["YARDLOCK_TRIVY_CONFIG_FAIL_SEVERITY"]
			_, proxy := env["HTTPS_PROXY"]
			worker := m.Metadata.Name == "t-yardlock-worker"
			if worker != cfg || worker != proxy {
				t.Errorf("%s/%s: settings %t, extraEnv %t", m.Kind, m.Metadata.Name, cfg, proxy)
			}
			if worker && (env["YARDLOCK_TRIVY_CONFIG_FAIL_SEVERITY"] != "high" || env["YARDLOCK_OSV_WARN_SEVERITY"] != "medium") {
				t.Errorf("worker settings %v", env)
			}
		}
	}

	helm, err := exec.LookPath("helm")
	if err != nil {
		t.Skip("helm not installed")
	}
	chart := filepath.Join("..", "..", "deploy", "helm", "yardlock")
	for name, args := range map[string][]string{
		"unknown setting":     {"--set", "config.scan.settings.TRIVY_SEVERITY=high"},
		"chart-set setting":   {"--set", "config.scan.settings.VULN_CACHE_DIR=/x"},
		"YARDLOCK_ extra env": {"--set", "worker.extraEnv[0].name=YARDLOCK_SCAN_ALLOW_PRIVILEGED_DB", "--set", "worker.extraEnv[0].value=true"},
	} {
		if out, err := exec.CommandContext(t.Context(), helm, append([]string{"template", "t", chart, "--set", "vulnDbUpdate.enabled=true"}, args...)...).CombinedOutput(); err == nil {
			t.Errorf("%s rendered: %s", name, out[:min(len(out), 200)])
		}
	}
}
