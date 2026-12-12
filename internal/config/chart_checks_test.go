package config

import (
	"bytes"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

type podSpec struct {
	Containers []struct {
		Name string `yaml:"name"`
		Env  []struct {
			Name  string `yaml:"name"`
			Value string `yaml:"value"`
		} `yaml:"env"`
		VolumeMounts []struct {
			Name      string `yaml:"name"`
			MountPath string `yaml:"mountPath"`
		} `yaml:"volumeMounts"`
	} `yaml:"containers"`
	Volumes []struct {
		Name      string `yaml:"name"`
		ConfigMap struct {
			Name string `yaml:"name"`
		} `yaml:"configMap"`
	} `yaml:"volumes"`
}

type podTemplate struct {
	Metadata struct {
		Annotations map[string]string `yaml:"annotations"`
	} `yaml:"metadata"`
	Spec podSpec `yaml:"spec"`
}

type manifest struct {
	Kind     string `yaml:"kind"`
	Metadata struct {
		Name string `yaml:"name"`
	} `yaml:"metadata"`
	Data map[string]string `yaml:"data"`
	Spec struct {
		Template    podTemplate `yaml:"template"`
		JobTemplate struct {
			Spec struct {
				Template podTemplate `yaml:"template"`
			} `yaml:"spec"`
		} `yaml:"jobTemplate"`
	} `yaml:"spec"`
}

func render(t *testing.T, args ...string) []manifest {
	t.Helper()
	helm, err := exec.LookPath("helm")
	if err != nil {
		t.Skip("helm not installed")
	}
	chart := filepath.Join("..", "..", "deploy", "helm", "yardlock")
	cmd := exec.CommandContext(t.Context(), helm, append([]string{"template", "t", chart, "--set", "vulnDbUpdate.enabled=true"}, args...)...)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("helm template: %v: %s", err, stderr.String())
	}
	var ms []manifest
	dec := yaml.NewDecoder(bytes.NewReader(out))
	for {
		var m manifest
		if err := dec.Decode(&m); errors.Is(err, io.EOF) {
			return ms
		} else if err != nil {
			t.Fatal(err)
		}
		ms = append(ms, m)
	}
}

// Every pod that reads the policy or runs checks (gateway, jobs and scan workers, vuln-db job) sees the same checks file.
func TestChartWiresChecksFile(t *testing.T) {
	for _, m := range render(t) {
		if m.Metadata.Name == "t-yardlock-checks" {
			t.Fatal("checks ConfigMap rendered without config.scan.checks")
		}
		for _, c := range append(m.Spec.Template.Spec.Containers, m.Spec.JobTemplate.Spec.Template.Spec.Containers...) {
			for _, e := range c.Env {
				if e.Name == "YARDLOCK_CHECKS_FILE" {
					t.Fatalf("%s/%s: YARDLOCK_CHECKS_FILE without checks", m.Kind, m.Metadata.Name)
				}
			}
		}
	}

	ms := render(t, "-f", filepath.Join("..", "..", "deploy", "helm", "yardlock", "ci", "checks-values.yaml"))
	var file string
	sums := map[string]bool{}
	roles := map[string]bool{}
	for _, m := range ms {
		if m.Kind == "ConfigMap" && m.Metadata.Name == "t-yardlock-checks" {
			file = m.Data["checks.yaml"]
		}
		tpl := m.Spec.Template
		if m.Kind == "CronJob" {
			tpl = m.Spec.JobTemplate.Spec.Template
		}
		for _, c := range tpl.Spec.Containers {
			env := map[string]string{}
			for _, e := range c.Env {
				env[e.Name] = e.Value
			}
			if env["YARDLOCK_POLICY_FILE"] == "" && env["YARDLOCK_SCANNERS"] == "" {
				continue
			}
			roles[m.Metadata.Name] = true
			if env["YARDLOCK_CHECKS_FILE"] != "/etc/yardlock/checks/checks.yaml" {
				t.Errorf("%s/%s: YARDLOCK_CHECKS_FILE %q", m.Kind, m.Metadata.Name, env["YARDLOCK_CHECKS_FILE"])
			}
			mounted := false
			for _, vm := range c.VolumeMounts {
				mounted = mounted || (vm.Name == "checks" && vm.MountPath == "/etc/yardlock/checks")
			}
			vol := false
			for _, v := range tpl.Spec.Volumes {
				vol = vol || (v.Name == "checks" && v.ConfigMap.Name == "t-yardlock-checks")
			}
			if !mounted || !vol {
				t.Errorf("%s/%s: checks ConfigMap not mounted", m.Kind, m.Metadata.Name)
			}
			sums[tpl.Metadata.Annotations["checksum/checks"]] = true
		}
	}
	for _, want := range []string{"t-yardlock-gateway", "t-yardlock-jobs", "t-yardlock-worker", "t-yardlock-vuln-db", "t-yardlock-vuln-db-seed"} {
		if !roles[want] {
			t.Errorf("%s does not read config (roles %v)", want, roles)
		}
	}
	if len(sums) != 1 || sums[""] {
		t.Errorf("checksum/checks annotations %v: every role must restart on the same change", sums)
	}

	path := filepath.Join(t.TempDir(), "checks.yaml")
	if err := os.WriteFile(path, []byte(file), 0o600); err != nil {
		t.Fatal(err)
	}
	env := map[string]string{"YARDLOCK_CHECKS_FILE": path, "YARDLOCK_SCANNERS": "integrity,eol,grype-vex"}
	c, err := Load(func(k string) string { return env[k] })
	if err != nil {
		t.Fatalf("rendered checks file: %v", err)
	}
	if !strings.Contains(strings.Join(c.Registry().Names(), ","), "grype-vex") {
		t.Fatalf("registry %v", c.Registry().Names())
	}
}
