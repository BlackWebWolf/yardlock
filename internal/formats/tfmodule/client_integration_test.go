//go:build integration

package tfmodule_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// clientBin returns terraform or tofu when it runs here (an asdf shim without a selected version does not).
func clientBin(t *testing.T, name string) string {
	t.Helper()
	bin, err := exec.LookPath(name)
	if err != nil {
		t.Skipf("%s not installed", name)
	}
	if err := exec.Command(bin, "version").Run(); err != nil {
		t.Skipf("%s does not run: %v", name, err)
	}
	return bin
}

// The CLI host block points the default registry's modules.v1 at a feed, so module sources keep their public
// addresses. Discovery is skipped for an overridden host, so plain http works and no TLS setup is needed.
func TestRealClientInit(t *testing.T) {
	for _, name := range []string{"terraform", "tofu"} {
		t.Run(name, func(t *testing.T) {
			bin := clientBin(t, name)
			e := newEnv(t)
			e.fetchApprove("acme/net/aws", "1.0.0", "prod")
			e.fetchApprove("acme/vpc/aws", "3.0.0", "prod")
			dir := t.TempDir()
			host := "registry.terraform.io"
			if name == "tofu" {
				host = "registry.opentofu.org"
			}
			rc := filepath.Join(dir, "cli.tfrc")
			check(t, os.WriteFile(rc, []byte(`host "`+host+`" {
  services = {
    "modules.v1" = "`+e.srv.URL+`/prod/terraform-module/v1/"
  }
}
credentials "`+host+`" {
  token = "`+token+`"
}
`), 0o600))
			run := func(version string) (string, error) {
				work := filepath.Join(dir, "work-"+version)
				check(t, os.MkdirAll(work, 0o700))
				check(t, os.WriteFile(filepath.Join(work, "main.tf"), []byte(`module "net" {
  source  = "acme/net/aws"
  version = "`+version+`"
}

module "vpc" {
  source  = "acme/vpc/aws"
  version = "3.0.0"
}
`), 0o600))
				cmd := exec.Command(bin, "init", "-no-color", "-input=false", "-backend=false")
				cmd.Dir = work
				cmd.Env = append(os.Environ(), "TF_CLI_CONFIG_FILE="+rc, "CHECKPOINT_DISABLE=1", "TF_IN_AUTOMATION=1")
				out, err := cmd.CombinedOutput()
				return string(out), err
			}

			out, err := run("1.0.0")
			if err != nil {
				t.Fatalf("%s init: %v\n%s", name, err, out)
			}
			work := filepath.Join(dir, "work-1.0.0")
			for f, want := range map[string]string{
				".terraform/modules/net/modules/net/main.tf":             `value = "one"`,
				".terraform/modules/vpc/terraform-aws-vpc-3.0.0/main.tf": `value = "a"`,
			} {
				b, err := os.ReadFile(filepath.Join(work, f))
				if err != nil || !strings.Contains(string(b), want) {
					t.Fatalf("%s: %v %q\ninit output:\n%s", f, err, b, out)
				}
			}

			// Unapproved versions are not listed, so the client stops at version selection.
			out, err = run("2.0.0")
			if err == nil || !strings.Contains(out, "acme/net/aws") || !strings.Contains(out, "1.0.0") {
				t.Fatalf("init with an unapproved module version: %v\n%s", err, out)
			}
		})
	}
}
