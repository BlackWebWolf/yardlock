// Package external runs a third-party CLI declared in the checks file (YARDLOCK_CHECKS_FILE) as a check. The CLI
// runs with the same isolation as trivy (no shell, own process group, clean environment, private temp dir, timeout,
// output cap) and its SARIF 2.1.0, CycloneDX VEX or OSV JSON output becomes findings of a signed verdict. Whoever
// writes the checks file is trusted: it chooses what runs inside the scan worker.
package external

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/BlackWebWolf/yardlock/internal/check"
	"github.com/BlackWebWolf/yardlock/internal/core"
	"github.com/BlackWebWolf/yardlock/internal/scan/vuln"
)

// Spec is one entry of the checks file.
type Spec struct {
	Name    string   `yaml:"name"`
	Kinds   []string `yaml:"kinds"`
	Formats []string `yaml:"formats"`
	Command string   `yaml:"command"`
	// Args may use {dir} (staged artifact), {file} (npm tarball, or the single raw/terraform file), {name},
	// {version} and {format}.
	Args    []string `yaml:"args"`
	Timeout string   `yaml:"timeout"`
	// Env lists worker environment variables passed through; SetEnv sets fixed values.
	Env    []string          `yaml:"env"`
	SetEnv map[string]string `yaml:"set_env"`
	// Network false (default) points the proxy variables at a closed port. Real isolation is the worker's
	// NetworkPolicy; this only stops tools that honour proxies.
	Network bool   `yaml:"network"`
	Output  string `yaml:"output"`
	// Severity maps the tool's own labels (SARIF levels, rating names) to critical, high, medium, low or info.
	Severity   map[string]string `yaml:"severity"`
	Thresholds struct {
		Fail string `yaml:"fail"`
		Warn string `yaml:"warn"`
	} `yaml:"thresholds"`
	ExitCodes []int  `yaml:"exit_codes"`
	Doc       string `yaml:"doc"`
}

type file struct {
	Checks []Spec `yaml:"checks"`
}

var (
	placeholderRE = regexp.MustCompile(`\{[a-z]+\}`)
	envRE         = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)
	placeholders  = []string{"{dir}", "{file}", "{name}", "{version}", "{format}"}
	// Variables an external check may not receive: ours, and the ones CleanEnv owns.
	reservedEnv = []string{"PATH", "HOME", "TMPDIR", "LANG"}
)

// Load parses a checks file into descriptors; the registry validates names, kinds and formats.
func Load(data []byte) ([]check.Descriptor, error) {
	var f file
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&f); err != nil && !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("checks file: %w", err)
	}
	var out []check.Descriptor
	var errs []error
	for i, s := range f.Checks {
		d, err := s.descriptor()
		if err != nil {
			errs = append(errs, fmt.Errorf("checks[%d] (%s): %w", i, s.Name, err))
			continue
		}
		out = append(out, d)
	}
	return out, errors.Join(errs...)
}

type compiled struct {
	Spec
	formats []core.Format
	timeout time.Duration
	sev     severities
	th      vuln.Thresholds
}

func (s Spec) compile() (compiled, error) {
	c := compiled{Spec: s, sev: severities{}}
	var errs []error
	bad := func(format string, a ...any) { errs = append(errs, fmt.Errorf(format, a...)) }
	if s.Command == "" {
		bad("command is required")
	}
	if len(s.Kinds) == 0 {
		bad("kinds is required")
	}
	for _, f := range s.Formats {
		if !core.Format(f).Valid() {
			bad("unknown format %q", f)
		}
		c.formats = append(c.formats, core.Format(f))
	}
	switch s.Output {
	case OutputSARIF, OutputCycloneDX, OutputOSV:
	default:
		bad("output %q: want %s, %s or %s", s.Output, OutputSARIF, OutputCycloneDX, OutputOSV)
	}
	for _, a := range s.Args {
		for _, p := range placeholderRE.FindAllString(a, -1) {
			if !slices.Contains(placeholders, p) {
				bad("args: unknown placeholder %s", p)
			}
		}
	}
	c.timeout = vuln.DefaultTimeout
	if s.Timeout != "" {
		d, err := time.ParseDuration(s.Timeout)
		if err != nil || d <= 0 {
			bad("timeout %q", s.Timeout)
		}
		c.timeout = d
	}
	envNames := slices.Concat(s.Env, sortedKeys(s.SetEnv))
	for _, e := range envNames {
		if !envRE.MatchString(e) || strings.HasPrefix(e, "YARDLOCK_") || slices.Contains(reservedEnv, e) {
			bad("env %q is not allowed", e)
		}
	}
	for label, name := range s.Severity {
		v, err := core.ParseSeverity(name)
		if err != nil || v == core.SeverityUnknown {
			bad("severity.%s: %q: want critical, high, medium, low or info", label, name)
		}
		c.sev[strings.ToLower(label)] = v
	}
	for _, t := range []struct {
		v   string
		dst *core.Severity
	}{{s.Thresholds.Fail, &c.th.Fail}, {s.Thresholds.Warn, &c.th.Warn}} {
		if t.v == "" {
			continue
		}
		v, err := vuln.ParseThreshold(t.v)
		if err != nil {
			bad("thresholds: %v", err)
		}
		*t.dst = v
	}
	if len(c.ExitCodes) == 0 {
		c.ExitCodes = []int{0}
	}
	return c, errors.Join(errs...)
}

func sortedKeys(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

func (s Spec) descriptor() (check.Descriptor, error) {
	c, err := s.compile()
	if err != nil {
		return check.Descriptor{}, err
	}
	kinds := make([]check.Kind, len(s.Kinds))
	for i, k := range s.Kinds {
		kinds[i] = check.Kind(k)
	}
	doc := s.Doc
	if doc == "" {
		doc = "external: " + s.Command
	}
	return check.Descriptor{
		Name:    s.Name,
		Kinds:   kinds,
		Formats: c.formats,
		Doc:     doc,
		New: func(d check.Deps) (core.Scanner, error) {
			if _, err := exec.LookPath(c.Command); err != nil {
				return nil, err
			}
			getenv := d.Getenv
			if getenv == nil {
				getenv = os.Getenv
			}
			return &Scanner{c: c, getenv: getenv}, nil
		},
	}, nil
}

type Scanner struct {
	c      compiled
	getenv func(string) string
	// TempDir is where per-scan work directories are created; empty means os.TempDir.
	TempDir string
}

func (s *Scanner) Name() string { return s.c.Name }

func (s *Scanner) Applies(f core.Format) bool { return slices.Contains(s.c.formats, f) }

func (s *Scanner) env(wd string) []string {
	var extra []string
	for _, k := range s.c.Env {
		if v := s.getenv(k); v != "" {
			extra = append(extra, k+"="+v)
		}
	}
	for _, k := range sortedKeys(s.c.SetEnv) {
		extra = append(extra, k+"="+s.c.SetEnv[k])
	}
	if !s.c.Network {
		const closed = "http://127.0.0.1:9"
		extra = append(extra, "HTTP_PROXY="+closed, "HTTPS_PROXY="+closed, "ALL_PROXY="+closed,
			"http_proxy="+closed, "https_proxy="+closed, "NO_PROXY=", "no_proxy=")
	}
	return vuln.CleanEnv(wd, extra...)
}

// stage lays the artifact out under dir and returns the {file} value.
func stage(ctx context.Context, a core.Artifact, dir string) (string, error) {
	switch a.Version.Ref.Format {
	case core.FormatNPM:
		if err := vuln.StageNPM(ctx, a, dir, vuln.DefaultMaxUnpackBytes); err != nil {
			return "", err
		}
		for _, f := range a.Files {
			if strings.HasSuffix(f.Path, ".tgz") || strings.HasSuffix(f.Path, ".tar.gz") {
				dst := filepath.Join(filepath.Dir(dir), "package.tgz")
				return dst, vuln.CopyFile(ctx, a, f, dst)
			}
		}
		return "", nil
	case core.FormatOCI:
		return dir, vuln.StageOCI(ctx, a, dir)
	}
	first := ""
	for _, f := range a.Files {
		base := filepath.Base(f.Path)
		if base == "." || base == "/" || base == ".." {
			return "", fmt.Errorf("%w: file path %q", core.ErrInvalid, f.Path)
		}
		dst := filepath.Join(dir, base)
		if err := vuln.CopyFile(ctx, a, f, dst); err != nil {
			return "", err
		}
		if first == "" {
			first = dst
		}
	}
	return first, nil
}

func (s *Scanner) Scan(ctx context.Context, a core.Artifact) (core.ScanVerdict, error) {
	start := time.Now()
	if !s.Applies(a.Version.Ref.Format) {
		return core.ScanVerdict{}, fmt.Errorf("%w: %s does not scan %s", core.ErrInvalid, s.c.Name, a.Version.Ref.Format)
	}
	ctx, cancel := context.WithTimeout(ctx, s.c.timeout)
	defer cancel()
	wd, err := vuln.WorkDir(s.TempDir)
	if err != nil {
		return core.ScanVerdict{}, err
	}
	defer func() { _ = os.RemoveAll(wd) }()
	dir := filepath.Join(wd, "artifact")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return core.ScanVerdict{}, err
	}
	fileArg, err := stage(ctx, a, dir)
	if err != nil {
		return core.ScanVerdict{}, err
	}
	rep := strings.NewReplacer("{dir}", dir, "{file}", fileArg, "{name}", a.Version.Ref.Name,
		"{version}", a.Version.Name, "{format}", string(a.Version.Ref.Format))
	args := make([]string, len(s.c.Args))
	for i, x := range s.c.Args {
		args[i] = rep.Replace(x)
	}
	r, err := vuln.Run(ctx, s.c.Command, args, s.env(wd), wd, vuln.DefaultMaxOutput)
	if err != nil {
		return core.ScanVerdict{}, err
	}
	if !slices.Contains(s.c.ExitCodes, r.Exit) {
		return core.ScanVerdict{}, vuln.ExitError(s.c.Name, r)
	}
	fs, err := parse(s.c.Output, r.Stdout, s.c.sev)
	if err != nil {
		return core.ScanVerdict{}, err
	}
	for i := range fs {
		fs[i].Location = vuln.RelTo(dir, fs[i].Location)
	}
	return vuln.Finish(s.c.Name, vuln.Config{Thresholds: s.c.th}, start, fs), nil
}
