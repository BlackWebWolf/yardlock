//go:build e2e

package terraform_test

import (
	"encoding/json"
	"encoding/pem"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
)

const tfMain = `terraform {
  required_providers {
    fake = { source = "hashicorp/fake" }
  }
}
`

func terraformBin(t *testing.T) string {
	t.Helper()
	tf, err := exec.LookPath("terraform")
	if err != nil {
		t.Skip("terraform not installed")
	}
	return tf
}

func runTF(t *testing.T, tf, dir string, env []string, args ...string) string {
	t.Helper()
	cmd := exec.Command(tf, args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), append(env, "CHECKPOINT_DISABLE=1")...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("terraform %s: %v\n%s", strings.Join(args, " "), err, out)
	}
	return string(out)
}

func TestTerraformInit(t *testing.T) {
	tf := terraformBin(t)
	if runtime.GOOS == "darwin" {
		t.Skip("Go on macOS ignores SSL_CERT_FILE, so terraform cannot trust the test server")
	}
	f := newFixture(t)
	plat := runtime.GOOS + "_" + runtime.GOARCH
	f.seed("1.0.0", []string{plat}, "prod")
	f.seed("2.0.0", []string{plat})

	srv := httptest.NewTLSServer(f.handler("https://yardlock.example"))
	t.Cleanup(srv.Close)
	dir := t.TempDir()
	certPath := filepath.Join(dir, "ca.pem")
	check(t, os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0o600))
	cli := filepath.Join(dir, "terraformrc")
	check(t, os.WriteFile(cli, []byte(`provider_installation {
  network_mirror {
    url = "`+srv.URL+`/prod/terraform/providers/"
  }
}
`), 0o600))
	work := filepath.Join(dir, "work")
	check(t, os.Mkdir(work, 0o700))
	check(t, os.WriteFile(filepath.Join(work, "main.tf"), []byte(tfMain), 0o600))

	out := runTF(t, tf, work, []string{"TF_CLI_CONFIG_FILE=" + cli, "SSL_CERT_FILE=" + certPath}, "init", "-no-color", "-input=false")
	lock, err := os.ReadFile(filepath.Join(work, ".terraform.lock.hcl"))
	check(t, err)
	if !regexp.MustCompile(`(?m)^\s*version\s*=\s*"1\.0\.0"$`).Match(lock) {
		t.Fatalf("lock file does not pin the approved version:\n%s\ninit output:\n%s", lock, out)
	}
}

// TestH1MatchesTerraform checks our h1 against the one terraform computes from the same zip.
func TestH1MatchesTerraform(t *testing.T) {
	tf := terraformBin(t)
	f := newFixture(t)
	plat := runtime.GOOS + "_" + runtime.GOARCH
	_, zips := f.seed("1.0.0", []string{plat}, "prod")

	srv := httptest.NewServer(f.handler(""))
	t.Cleanup(srv.Close)
	_, body, _ := get(t, srv, mirror+"1.0.0.json")
	var ver struct {
		Archives map[string]struct {
			Hashes []string `json:"hashes"`
		} `json:"archives"`
	}
	check(t, json.Unmarshal(body, &ver))
	hashes := ver.Archives[plat].Hashes

	dir := t.TempDir()
	fsMirror := filepath.Join(dir, "mirror", "registry.terraform.io", "hashicorp", "fake")
	check(t, os.MkdirAll(fsMirror, 0o700))
	check(t, os.WriteFile(filepath.Join(fsMirror, "terraform-provider-fake_1.0.0_"+plat+".zip"), zips[plat], 0o600))
	work := filepath.Join(dir, "work")
	check(t, os.Mkdir(work, 0o700))
	check(t, os.WriteFile(filepath.Join(work, "main.tf"), []byte(tfMain), 0o600))
	runTF(t, tf, work, nil, "providers", "lock", "-fs-mirror="+filepath.Join(dir, "mirror"), "-platform="+plat)
	lock, err := os.ReadFile(filepath.Join(work, ".terraform.lock.hcl"))
	check(t, err)
	if h1 := hashes[1]; !strings.Contains(string(lock), `"`+h1+`"`) {
		t.Fatalf("terraform lock file lacks %s:\n%s", h1, lock)
	}
}
