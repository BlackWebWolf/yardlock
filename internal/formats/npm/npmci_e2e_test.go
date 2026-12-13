//go:build e2e && integration

package npm_test

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func writeProject(t *testing.T, e *env, deps map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	lock := map[string]any{}
	for name, ver := range deps {
		lock["node_modules/"+name] = map[string]any{
			"version":   ver,
			"resolved":  e.srv.URL + "/prod/npm/" + name + "/-/" + name + "-" + ver + ".tgz",
			"integrity": e.up.Integrity(name, ver),
		}
	}
	lock[""] = map[string]any{"name": "app", "version": "1.0.0", "dependencies": deps}
	write := func(name string, v any) {
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, name), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("package.json", map[string]any{"name": "app", "version": "1.0.0", "dependencies": deps})
	write("package-lock.json", map[string]any{"name": "app", "version": "1.0.0", "lockfileVersion": 3, "requires": true, "packages": lock})
	return dir
}

func npmCI(t *testing.T, dir, registry string) (string, error) {
	t.Helper()
	bin, err := exec.LookPath("npm")
	if err != nil {
		t.Skip("npm not installed")
	}
	cmd := exec.Command(bin, "ci", "--registry", registry, "--cache", filepath.Join(dir, ".cache"),
		"--userconfig", filepath.Join(dir, "npmrc"), "--fetch-retries", "0", "--no-audit", "--no-fund")
	cmd.Dir = dir
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func TestNPMCIAllApproved(t *testing.T) {
	e := newEnv(t, nil)
	e.fetchApprove(t, "tiny-a", "1.1.0", "prod")
	e.fetchApprove(t, "tiny-b", "0.2.0", "prod")
	dir := writeProject(t, e, map[string]string{"tiny-a": "1.1.0", "tiny-b": "0.2.0"})
	if out, err := npmCI(t, dir, e.srv.URL+"/prod/npm/"); err != nil {
		t.Fatalf("npm ci: %v\n%s", err, out)
	}
	for _, p := range []string{"tiny-a", "tiny-b"} {
		if _, err := os.Stat(filepath.Join(dir, "node_modules", p, "package.json")); err != nil {
			t.Errorf("%s not installed: %v", p, err)
		}
	}
}

func TestNPMCIUnapprovedFails(t *testing.T) {
	e := newEnv(t, nil)
	e.fetchApprove(t, "tiny-a", "1.1.0", "prod")
	dir := writeProject(t, e, map[string]string{"tiny-a": "1.1.0", "tiny-b": "0.2.0"})
	out, err := npmCI(t, dir, e.srv.URL+"/prod/npm/")
	if err == nil {
		t.Fatalf("npm ci succeeded with an unapproved dependency\n%s", out)
	}
	if want := e.srv.URL + "/prod/npm/tiny-b/-/tiny-b-0.2.0.tgz"; !strings.Contains(out, want) {
		t.Fatalf("output lacks %s:\n%s", want, out)
	}
	if want := e.srv.URL + "/requests/new?feed=prod&format=npm&package=tiny-b&version=0.2.0"; !strings.Contains(out, want) {
		t.Fatalf("output lacks request URL %s:\n%s", want, out)
	}
}
