package vuln

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/BlackWebWolf/yardlock/internal/check"
	"github.com/BlackWebWolf/yardlock/internal/core"
	"github.com/BlackWebWolf/yardlock/internal/scan/eol"
)

var TrivyCheck = check.Descriptor{
	Name:     "trivy",
	Kinds:    []check.Kind{check.KindVulnerability},
	Formats:  []core.Format{core.FormatNPM, core.FormatOCI},
	Settings: Settings("TRIVY", "trivy"),
	Binaries: []string{"TRIVY_BINARY"},
	Doc:      "Trivy offline vulnerability scan; also reports an end-of-life OS (eol.os) and image runtime (eol.runtime)",
	New: func(d check.Deps) (core.Scanner, error) {
		c, err := ConfigFrom(d, "TRIVY")
		if err != nil {
			return nil, err
		}
		return NewTrivy(c)
	},
	UpdateDB: func(ctx context.Context, d check.Deps) error {
		c, err := ConfigFrom(d, "TRIVY")
		if err != nil {
			return err
		}
		t, err := NewTrivy(c)
		if err != nil {
			return err
		}
		return t.UpdateDB(ctx)
	},
}

var OSVCheck = check.Descriptor{
	Name:     "osv",
	Kinds:    []check.Kind{check.KindVulnerability},
	Formats:  []core.Format{core.FormatNPM, core.FormatGo},
	Settings: Settings("OSV", "osv-scanner"),
	Binaries: []string{"OSV_BINARY"},
	Doc:      "OSV-Scanner offline scan of the npm package or Go module version itself",
	New: func(d check.Deps) (core.Scanner, error) {
		c, err := ConfigFrom(d, "OSV")
		if err != nil {
			return nil, err
		}
		return NewOSV(c)
	},
	UpdateDB: func(ctx context.Context, d check.Deps) error {
		c, err := ConfigFrom(d, "OSV")
		if err != nil {
			return err
		}
		o, err := NewOSV(c)
		if err != nil {
			return err
		}
		return o.UpdateDB(ctx)
	},
}

// Trivy flags and OSV-Scanner flags live here only. The memory cache backend keeps trivy from opening
// <cache>/fanal/fanal.db for writing, so the database may be mounted read-only.
func trivyFlags(cache string) []string {
	return []string{"--format", "json", "--quiet", "--scanners", "vuln", "--skip-db-update",
		"--skip-java-db-update", "--offline-scan", "--disable-telemetry", "--cache-backend", "memory", "--cache-dir", cache}
}

func osvScanArgs(dir string) []string {
	return []string{"scan", "source", "--format", "json", "--verbosity", "error", "--offline", "-r", dir}
}

func osvDownloadArgs(dir string) []string {
	return []string{"scan", "source", "--format", "json", "--verbosity", "error", "--offline-vulnerabilities", "--download-offline-databases", "-r", dir}
}

const osvCacheEnv = "OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY"

func WorkDir(tmp string) (string, error) {
	return os.MkdirTemp(tmp, "yardlock-vuln-")
}

func Finish(name string, cfg Config, start time.Time, fs []core.Finding) core.ScanVerdict {
	st := cfg.Thresholds.Status(fs)
	if st == core.VerdictPass && slices.ContainsFunc(fs, eol.Is) {
		st = core.VerdictWarn
	}
	return core.ScanVerdict{
		Scanner:    name,
		Status:     st,
		Findings:   fs,
		Summary:    Summarize(name, fs),
		StartedAt:  start,
		FinishedAt: time.Now(),
	}
}

type Trivy struct{ cfg Config }

func NewTrivy(cfg Config) (*Trivy, error) {
	c, err := cfg.WithDefaults("trivy")
	if err != nil {
		return nil, err
	}
	return &Trivy{c}, nil
}

func (*Trivy) Name() string { return "trivy" }

func (*Trivy) Applies(f core.Format) bool { return f == core.FormatNPM || f == core.FormatOCI }

func (t *Trivy) Scan(ctx context.Context, a core.Artifact) (core.ScanVerdict, error) {
	start := time.Now()
	ctx, cancel := context.WithTimeout(ctx, t.cfg.Timeout)
	defer cancel()
	wd, err := WorkDir(t.cfg.TempDir)
	if err != nil {
		return core.ScanVerdict{}, err
	}
	defer func() { _ = os.RemoveAll(wd) }()

	args := append([]string{}, trivyFlags(t.cfg.CacheDir)...)
	switch a.Version.Ref.Format {
	case core.FormatNPM:
		if err := StageNPM(ctx, a, wd, t.cfg.MaxUnpackBytes); err != nil {
			return core.ScanVerdict{}, err
		}
		args = append([]string{"fs"}, append(args, wd)...)
	case core.FormatOCI:
		img := filepath.Join(wd, "image")
		if err := StageOCI(ctx, a, img); err != nil {
			return core.ScanVerdict{}, err
		}
		args = append([]string{"image"}, append(args, "--input", img)...)
	default:
		return core.ScanVerdict{}, fmt.Errorf("%w: trivy does not scan %s", core.ErrInvalid, a.Version.Ref.Format)
	}
	r, err := Run(ctx, t.cfg.Binary, args, CleanEnv(wd), wd, t.cfg.MaxOutput)
	if err != nil {
		return core.ScanVerdict{}, err
	}
	if r.Exit != 0 {
		return core.ScanVerdict{}, ExitError("trivy", r)
	}
	fs, err := parseTrivy(r.Stdout)
	if err != nil {
		return core.ScanVerdict{}, err
	}
	for i := range fs {
		fs[i].Location = RelTo(wd, fs[i].Location)
	}
	if a.Version.Ref.Format == core.FormatOCI {
		eolFs, err := trivyEOL(r.Stdout, a.Version.Ref.Name, time.Now())
		if err != nil {
			return core.ScanVerdict{}, err
		}
		fs = append(eolFs, fs...)
	}
	return Finish("trivy", t.cfg, start, fs), nil
}

// UpdateDB refreshes the offline database; it is the only call that uses the network.
func (t *Trivy) UpdateDB(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, t.cfg.Timeout)
	defer cancel()
	wd, err := WorkDir(t.cfg.TempDir)
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(wd) }()
	r, err := Run(ctx, t.cfg.Binary, []string{"image", "--download-db-only", "--quiet", "--disable-telemetry", "--cache-dir", t.cfg.CacheDir},
		append(CleanEnv(wd), "SSL_CERT_DIR=/etc/ssl/certs"), wd, t.cfg.MaxOutput)
	if err != nil {
		return err
	}
	if r.Exit != 0 {
		return ExitError("trivy db update", r)
	}
	return nil
}

type OSV struct{ cfg Config }

func NewOSV(cfg Config) (*OSV, error) {
	c, err := cfg.WithDefaults("osv-scanner")
	if err != nil {
		return nil, err
	}
	return &OSV{c}, nil
}

func (*OSV) Name() string { return "osv" }

func (*OSV) Applies(f core.Format) bool { return f == core.FormatNPM || f == core.FormatGo }

func (o *OSV) Scan(ctx context.Context, a core.Artifact) (core.ScanVerdict, error) {
	start := time.Now()
	ctx, cancel := context.WithTimeout(ctx, o.cfg.Timeout)
	defer cancel()
	wd, err := WorkDir(o.cfg.TempDir)
	if err != nil {
		return core.ScanVerdict{}, err
	}
	defer func() { _ = os.RemoveAll(wd) }()
	args := osvScanArgs(wd)
	switch a.Version.Ref.Format {
	case core.FormatNPM:
		err = StageNPM(ctx, a, wd, o.cfg.MaxUnpackBytes)
	case core.FormatGo:
		// Call analysis would judge vulnerabilities by the stub's (absent) code and hide them as uncalled.
		args = append([]string{args[0], args[1], "--no-call-analysis=go"}, args[2:]...)
		err = WriteSelfGoMod(filepath.Join(wd, "self"), a.Version.Ref.Name, a.Version.Name)
	default:
		err = fmt.Errorf("%w: osv does not scan %s", core.ErrInvalid, a.Version.Ref.Format)
	}
	if err != nil {
		return core.ScanVerdict{}, err
	}
	r, err := Run(ctx, o.cfg.Binary, args, CleanEnv(wd, osvCacheEnv+"="+o.cfg.CacheDir), wd, o.cfg.MaxOutput)
	if err != nil {
		return core.ScanVerdict{}, err
	}
	// osv-scanner exits 1 when it found vulnerabilities; other codes are failures.
	if r.Exit != 0 && r.Exit != 1 {
		return core.ScanVerdict{}, ExitError("osv-scanner", r)
	}
	fs, err := ParseOSV(r.Stdout)
	if err != nil {
		return core.ScanVerdict{}, err
	}
	if r.Exit == 1 && len(fs) == 0 {
		return core.ScanVerdict{}, ExitError("osv-scanner", r)
	}
	for i := range fs {
		fs[i].Location = RelTo(wd, fs[i].Location)
	}
	return Finish("osv", o.cfg, start, fs), nil
}

// UpdateDB downloads the npm advisory database by scanning a stub lockfile online.
func (o *OSV) UpdateDB(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, o.cfg.Timeout)
	defer cancel()
	wd, err := WorkDir(o.cfg.TempDir)
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(wd) }()
	if err := WriteSelfLock(wd, "yardlock-db-refresh", "0.0.0"); err != nil {
		return err
	}
	if err := WriteSelfGoMod(filepath.Join(wd, "go"), "example.com/yardlock-db-refresh", "v0.0.0"); err != nil {
		return err
	}
	r, err := Run(ctx, o.cfg.Binary, osvDownloadArgs(wd),
		append(CleanEnv(wd, osvCacheEnv+"="+o.cfg.CacheDir), "SSL_CERT_DIR=/etc/ssl/certs"), wd, o.cfg.MaxOutput)
	if err != nil {
		return err
	}
	if r.Exit != 0 && r.Exit != 1 {
		return ExitError("osv-scanner db update", r)
	}
	return nil
}

func RelTo(base, p string) string {
	if rel, err := filepath.Rel(base, p); err == nil && filepath.IsLocal(rel) {
		return rel
	}
	return p
}
