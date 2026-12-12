package cli

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func runSetupCmd(t *testing.T, env map[string]string, args ...string) (int, string, string) {
	t.Helper()
	e := Env{Getenv: func(k string) string { return env[k] }}
	for _, c := range e.Commands() {
		if c.Name == "setup" {
			var out, errw bytes.Buffer
			code := c.Run(context.Background(), args, &out, &errw)
			return code, out.String(), errw.String()
		}
	}
	t.Fatal("no setup command")
	return 0, "", ""
}

func TestSetupPrint(t *testing.T) {
	env := map[string]string{"YARDLOCK_URL": "https://yardlock.example.com", "YARDLOCK_TOKEN": "ylk_secret"}
	var all strings.Builder
	for _, args := range [][]string{
		{"all", "--feed", "prod", "--repo", "jetstack", "--modules"},
		{"terraform", "--feed", "sandbox", "--url", "https://yardlock.localhost:8443"},
	} {
		code, out, errw := runSetupCmd(t, env, args...)
		if code != 0 {
			t.Fatalf("%v: exit %d %s", args, code, errw)
		}
		all.WriteString("$ yardlock setup " + strings.Join(args, " ") + "\n" + out + "\n")
	}
	got := all.String()
	if strings.Contains(got, "ylk_secret") {
		t.Fatal("token printed")
	}
	if strings.Contains(got, "GOAUTH=\"command") || strings.Contains(got, "GOAUTH='command") {
		t.Fatal("GOAUTH must be the program path")
	}
	golden(t, "setup.golden.txt", got)

	for _, args := range [][]string{{"pip", "--feed", "prod"}, {"npm"}, {}} {
		if code, _, _ := runSetupCmd(t, env, args...); code != ExitUsage {
			t.Errorf("%v: exit %d", args, code)
		}
	}
	if code, out, _ := runSetupCmd(t, env, "containerd"); code != 0 || !strings.Contains(out, `server = "https://yardlock.example.com"`) {
		t.Errorf("containerd without feed: exit %d\n%s", code, out)
	}
}

func TestSetupWrite(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "cfg")
	ca := filepath.Join(t.TempDir(), "ca.crt")
	if err := os.WriteFile(ca, []byte("-----BEGIN CERTIFICATE-----\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	env := map[string]string{"YARDLOCK_URL": "https://yardlock.localhost:8443", "YARDLOCK_TOKEN": "ylk_secret", "YARDLOCK_FEED": "sandbox"}
	code, out, errw := runSetupCmd(t, env, "all", "--write", "--dir", dir, "--ca", ca)
	if code != 0 {
		t.Fatalf("exit %d\n%s", code, errw)
	}
	if strings.Contains(out+errw, "ylk_secret") {
		t.Fatal("token printed")
	}
	for _, want := range []string{"export NPM_CONFIG_USERCONFIG=" + dir + "/npmrc", "export GOAUTH=" + dir + "/goauth",
		"export TF_CLI_CONFIG_FILE=" + dir + "/terraformrc"} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
	if !strings.Contains(out, "security add-trusted-cert") && !strings.Contains(out, "export SSL_CERT_FILE=") {
		t.Errorf("no CA trust note:\n%s", out)
	}
	if st, err := os.Stat(dir); err != nil || st.Mode().Perm() != 0o700 {
		t.Fatalf("dir: %v %v", st, err)
	}
	for name, perm := range map[string]os.FileMode{"npmrc": 0o600, "terraformrc": 0o600, "goauth": 0o700} {
		st, err := os.Stat(filepath.Join(dir, name))
		if err != nil || st.Mode().Perm() != perm {
			t.Errorf("%s: %v %v", name, st, err)
		}
	}
	read := func(name string) string { b, _ := os.ReadFile(filepath.Join(dir, name)); return string(b) }
	if rc := read("npmrc"); !strings.Contains(rc, "//yardlock.localhost:8443/sandbox/npm/:_authToken=${YARDLOCK_TOKEN}") ||
		!strings.Contains(rc, "cafile="+ca) || strings.Contains(rc, "ylk_secret") {
		t.Errorf("npmrc:\n%s", rc)
	}
	if h := read("goauth"); !strings.HasPrefix(h, "#!/bin/sh\n") || !strings.Contains(h, `printf 'https://yardlock.localhost:8443/\n\nAuthorization: Bearer %s\n\n' "$YARDLOCK_TOKEN"`) {
		t.Errorf("goauth:\n%s", h)
	}
	if rc := read("terraformrc"); !strings.Contains(rc, `credentials "yardlock.localhost:8443"`) || !strings.Contains(rc, "ylk_secret") {
		t.Errorf("terraformrc for a host with a port needs the token:\n%s", rc)
	}

	env["YARDLOCK_URL"] = "https://yardlock.example.com"
	if code, out, errw := runSetupCmd(t, env, "terraform", "--write", "--dir", dir); code != 0 || !strings.Contains(out, `export TF_TOKEN_yardlock_example_com="$YARDLOCK_TOKEN"`) {
		t.Fatalf("exit %d\n%s%s", code, out, errw)
	}
	if rc := read("terraformrc"); strings.Contains(rc, "ylk_secret") || strings.Contains(rc, "credentials") {
		t.Errorf("terraformrc without a port should leave the token in the environment:\n%s", rc)
	}
}
