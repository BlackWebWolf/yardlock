package cli

import (
	"context"
	"flag"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
)

var setupFormats = []string{"npm", "go", "terraform", "helm", "docker", "containerd"}

var setupSpec = spec{
	name:    "setup",
	summary: "print or --write client configuration for a feed: npm, go, terraform, helm, docker, containerd",
	usage:   "<npm|go|terraform|helm|docker|containerd|all> --feed prod [--write [--dir DIR]] [--ca FILE] [--repo ALIAS ...] [--modules]",
	flags: func(o *opts, fs *flag.FlagSet) {
		fs.Var(&o.feeds, "feed", "feed (default $YARDLOCK_FEED)")
		fs.BoolVar(&o.write, "write", false, "write npmrc, terraformrc and the GOAUTH helper into --dir (0600, helper 0700)")
		fs.StringVar(&o.dir, "dir", "", "directory for --write (default $HOME/.config/yardlock)")
		fs.StringVar(&o.ca, "ca", "", "CA certificate the server's TLS chains to, when not publicly trusted (local stack: deploy/local/.state/ca.crt)")
		fs.Var(&o.repos, "repo", "helm: classic repository alias configured on the server (repeatable)")
		fs.BoolVar(&o.modules, "modules", false, "terraform: also route registry.terraform.io modules to the feed (terraform-module format)")
	},
	run: runSetup,
}

type setupCtx struct {
	r          *runner
	base, host string // base URL without trailing slash; host[:port]
	feed       string
	ca         string
	dir        string
	written    []string
}

func runSetup(_ context.Context, r *runner, pos []string) error {
	if len(pos) != 1 {
		return usagef("expected one of %s or all", strings.Join(setupFormats, ", "))
	}
	formats := []string{pos[0]}
	if pos[0] == "all" {
		formats = setupFormats
	} else if !slices.Contains(setupFormats, pos[0]) {
		return usagef("unknown format %q (%s or all)", pos[0], strings.Join(setupFormats, ", "))
	}
	if r.o.url == "" {
		return usagef("server URL is required (--url or YARDLOCK_URL)")
	}
	u, err := url.Parse(r.o.url)
	if err != nil || u.Host == "" || u.User != nil || (u.Scheme != "https" && u.Scheme != "http") {
		return usagef("invalid server URL: expected https://host[:port]")
	}
	s := &setupCtx{r: r, base: strings.TrimRight(u.Scheme+"://"+u.Host+u.Path, "/"), host: u.Host}
	if len(r.o.feeds) > 1 {
		return usagef("give one --feed")
	}
	if len(r.o.feeds) == 1 {
		s.feed = r.o.feeds[0]
	} else {
		s.feed = r.env.Getenv("YARDLOCK_FEED")
	}
	if s.feed == "" && pos[0] != "containerd" {
		return usagef("--feed is required (or set YARDLOCK_FEED)")
	}
	if r.o.ca != "" {
		if s.ca, err = filepath.Abs(r.o.ca); err != nil {
			return err
		}
		if _, err := os.Stat(s.ca); err != nil {
			return fmt.Errorf("--ca: %w", err)
		}
	}
	if r.o.write {
		if s.dir = r.o.dir; s.dir == "" {
			home := r.env.Getenv("HOME")
			if home == "" {
				return usagef("--dir is required when HOME is unset")
			}
			s.dir = filepath.Join(home, ".config", "yardlock")
		}
		if s.dir, err = filepath.Abs(s.dir); err != nil {
			return err
		}
		if err := os.MkdirAll(s.dir, 0o700); err != nil {
			return err
		}
		if err := os.Chmod(s.dir, 0o700); err != nil {
			return err
		}
	}
	for i, f := range formats {
		if i > 0 {
			s.p("")
		}
		var err error
		switch f {
		case "npm":
			err = s.npm()
		case "go":
			err = s.goSetup()
		case "terraform":
			err = s.terraform()
		case "helm":
			s.helm()
		case "docker":
			s.docker()
		case "containerd":
			s.containerd()
		}
		if err != nil {
			return err
		}
	}
	if s.ca != "" && (slices.Contains(formats, "go") || slices.Contains(formats, "terraform") || slices.Contains(formats, "helm")) {
		s.p("")
		s.trustNote()
	}
	return nil
}

func (s *setupCtx) p(format string, a ...any) { _, _ = fmt.Fprintf(s.r.out, format+"\n", a...) }

// write stores content at dir/name atomically with mode perm.
func (s *setupCtx) write(name, content string, perm os.FileMode) (string, error) {
	path := filepath.Join(s.dir, name)
	tmp, err := os.CreateTemp(s.dir, "."+name+".*")
	if err != nil {
		return "", err
	}
	defer func() { _ = os.Remove(tmp.Name()) }()
	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return "", err
	}
	if _, err := tmp.WriteString(content); err != nil {
		_ = tmp.Close()
		return "", err
	}
	if err := tmp.Close(); err != nil {
		return "", err
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		return "", err
	}
	s.written = append(s.written, path)
	_, _ = fmt.Fprintf(s.r.errw, "wrote %s\n", path)
	return path, nil
}

func (s *setupCtx) npm() error {
	reg := s.base + "/" + s.feed + "/npm/"
	rc := fmt.Sprintf("registry=%s\n//%s/%s/npm/:_authToken=${YARDLOCK_TOKEN}\n", reg, strings.TrimPrefix(strings.TrimPrefix(s.base, "https://"), "http://"), s.feed)
	if s.ca != "" {
		rc += "cafile=" + s.ca + "\n"
	}
	if s.r.o.write {
		path, err := s.write("npmrc", rc, 0o600)
		if err != nil {
			return err
		}
		s.p("# npm: npm expands ${YARDLOCK_TOKEN} from the environment when it reads the file")
		s.p("export NPM_CONFIG_USERCONFIG=%s", shQuote(path))
		return nil
	}
	s.p("# npm: ~/.npmrc or the project's .npmrc; npm expands ${YARDLOCK_TOKEN} from the environment (docs/clients/npm.md)")
	_, _ = fmt.Fprint(s.r.out, rc)
	return nil
}

func (s *setupCtx) goSetup() error {
	helper := fmt.Sprintf("#!/bin/sh\nprintf '%s/\\n\\nAuthorization: Bearer %%s\\n\\n' \"$YARDLOCK_TOKEN\"\n", s.base)
	if strings.HasPrefix(s.base, "http://") {
		_, _ = fmt.Fprintln(s.r.errw, "warning: the go command sends GOAUTH headers only over HTTPS")
	}
	s.p("# Go (docs/clients/go.md): never append ,direct to GOPROXY")
	s.p("export GOPROXY=%s/%s/go", s.base, s.feed)
	s.p("export GOFLAGS=-mod=mod")
	if s.r.o.write {
		path, err := s.write("goauth", helper, 0o700)
		if err != nil {
			return err
		}
		s.p("export GOAUTH=%s", shQuote(path))
		return nil
	}
	s.p(`mkdir -p -m 700 "$HOME/.config/yardlock"`)
	s.p(`cat >"$HOME/.config/yardlock/goauth" <<'EOF'`)
	_, _ = fmt.Fprint(s.r.out, helper)
	s.p("EOF")
	s.p(`chmod 700 "$HOME/.config/yardlock/goauth"`)
	s.p(`export GOAUTH="$HOME/.config/yardlock/goauth"`)
	return nil
}

// tfTokenEnv is Terraform's credentials variable for host, or "" when the host has a port, which it cannot express.
func tfTokenEnv(host string) string {
	if strings.Contains(host, ":") {
		return ""
	}
	return "TF_TOKEN_" + strings.ReplaceAll(strings.ReplaceAll(host, "-", "__"), ".", "_")
}

func (s *setupCtx) terraform() error {
	var b strings.Builder
	fmt.Fprintf(&b, "provider_installation {\n  network_mirror {\n    url = \"%s/%s/terraform/providers/\"\n  }\n", s.base, s.feed)
	b.WriteString("  direct {\n    exclude = [\"*/*\"]   # never fall back to the public registry\n  }\n}\n")
	if s.r.o.modules {
		fmt.Fprintf(&b, "\nhost \"registry.terraform.io\" {\n  services = {\n    \"modules.v1\" = \"%s/%s/terraform-module/v1/\"\n  }\n}\n", s.base, s.feed)
	}
	env := tfTokenEnv(s.host)
	creds := func(token string) string {
		return fmt.Sprintf("\ncredentials %q {\n  token = %q\n}\n", s.host, token)
	}
	exports := []string{}
	if env != "" {
		exports = append(exports, fmt.Sprintf(`export %s="$YARDLOCK_TOKEN"`, env))
	}
	if s.r.o.modules {
		exports = append(exports, `export TF_TOKEN_registry_terraform_io="$YARDLOCK_TOKEN"`)
	}
	if s.r.o.write {
		rc := b.String()
		if env == "" {
			// Terraform reads no variable for a host with a port: the token has to be in the 0600 file.
			if s.r.o.token == "" {
				return usagef("terraform: %s has a port, so the token goes into the file; set YARDLOCK_TOKEN", s.host)
			}
			rc += creds(s.r.o.token)
		}
		path, err := s.write("terraformrc", rc, 0o600)
		if err != nil {
			return err
		}
		s.p("# Terraform / OpenTofu (docs/clients/terraform.md)")
		if env == "" {
			s.p("# %s has a port, which TF_TOKEN_* cannot name: the file holds the token (0600)", s.host)
		}
		s.p("export TF_CLI_CONFIG_FILE=%s", shQuote(path))
		for _, e := range exports {
			s.p("%s", e)
		}
		return nil
	}
	s.p("# Terraform / OpenTofu: ~/.terraformrc or the file named by TF_CLI_CONFIG_FILE (docs/clients/terraform.md)")
	_, _ = fmt.Fprint(s.r.out, b.String())
	if env == "" {
		s.p("%s", strings.TrimRight(creds("ylk_..."), "\n"))
		s.p("# %s has a port, which TF_TOKEN_* cannot name: put the API token in the credentials block above", s.host)
		s.p("# (yardlock setup terraform --write does, in a 0600 file).")
	} else {
		s.p("# credentials: from the environment, or a credentials %q block with the token", s.host)
	}
	for _, e := range exports {
		s.p("%s", e)
	}
	return nil
}

func (s *setupCtx) helm() {
	s.p("# Helm (docs/clients/helm.md); classic repositories are the aliases the server maps (YARDLOCK_HELM_REPOSITORIES)")
	if len(s.r.o.repos) == 0 {
		s.p(`# helm repo add <alias> %s/%s/helm/<alias> --username token --password "$YARDLOCK_TOKEN"   (--repo ALIAS fills it in)`, s.base, s.feed)
	}
	for _, a := range s.r.o.repos {
		s.p(`helm repo add %s %s/%s/helm/%s --username token --password "$YARDLOCK_TOKEN"`, shQuote(a), s.base, s.feed, shQuote(a))
	}
	s.p(`helm registry login %s --username token --password "$YARDLOCK_TOKEN"`, s.host)
	s.p("# OCI charts: helm pull oci://%s/%s/<registry>/<path>/<chart> --version <version>", s.host, s.feed)
	s.writeSkipped("helm")
}

func (s *setupCtx) docker() {
	s.p("# Docker / OCI (docs/clients/docker.md): the feed is the first element of the image name")
	s.p(`printf '%%s' "$YARDLOCK_TOKEN" | docker login %s --username token --password-stdin`, s.host)
	s.p("# FROM %s/%s/library/alpine:3.20@sha256:<digest>   (always pin by digest)", s.host, s.feed)
	if s.ca != "" {
		s.p("# Trust the CA for this registry (in the VM for colima; no daemon restart):")
		s.p("sudo mkdir -p /etc/docker/certs.d/%s", s.host)
		s.p("sudo cp %s /etc/docker/certs.d/%s/ca.crt", shQuote(s.ca), s.host)
	}
	s.writeSkipped("docker")
}

func (s *setupCtx) containerd() {
	s.p("# containerd: /etc/containerd/certs.d/docker.io/hosts.toml, with config_path = \"/etc/containerd/certs.d\" for the")
	s.p("# CRI registry plugin. Docker Hub names go to Yardlock with no fallback to Docker Hub; the gateway serves them")
	s.p("# from YARDLOCK_OCI_DEFAULT_FEED. Node pulls need a token in the CRI registry auth config or anonymous pull")
	s.p("# (docs/securing-your-environment.md).")
	s.p("server = %q   # not registry-1.docker.io, which containerd would fall back to", s.base)
	s.p("")
	s.p("[host.%q]", s.base)
	s.p(`  capabilities = ["pull", "resolve"]`)
	if s.ca != "" {
		s.p("  ca = \"/etc/containerd/certs.d/docker.io/yardlock-ca.crt\"   # copy %s there", s.ca)
	}
	s.writeSkipped("containerd")
}

func (s *setupCtx) writeSkipped(format string) {
	if s.r.o.write {
		_, _ = fmt.Fprintf(s.r.errw, "%s: nothing written (system or tool configuration); run or place the lines above yourself\n", format)
	}
}

// trustNote: macOS Go, Terraform and Helm verify TLS against the keychain and ignore SSL_CERT_FILE.
func (s *setupCtx) trustNote() {
	if runtime.GOOS == "darwin" {
		s.p("# macOS: go, terraform and helm ignore SSL_CERT_FILE and trust only the keychain. To trust this CA for your")
		s.p("# user (it then signs any host for this account: only do this for a CA you control):")
		s.p(`#   security add-trusted-cert -r trustRoot -k "$HOME/Library/Keychains/login.keychain-db" %s`, shQuote(s.ca))
		s.p("# Remove it again with: security remove-trusted-cert %s", shQuote(s.ca))
		return
	}
	s.p("# go, terraform and helm read extra CAs from SSL_CERT_FILE (replaces the system bundle for that process):")
	s.p("export SSL_CERT_FILE=%s", shQuote(s.ca))
}

func shQuote(s string) string {
	safe := func(r rune) bool {
		return r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("/._-+:@=,", r)
	}
	if s != "" && strings.IndexFunc(s, func(r rune) bool { return !safe(r) }) < 0 {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}
