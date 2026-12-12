package vuln

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/BlackWebWolf/yardlock/internal/core"
	"github.com/BlackWebWolf/yardlock/internal/scan/eol"
)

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

func workDir(tmp string) (string, error) {
	return os.MkdirTemp(tmp, "yardlock-vuln-")
}

func finish(name string, cfg Config, start time.Time, fs []core.Finding) core.ScanVerdict {
	st := cfg.Thresholds.Status(fs)
	if st == core.VerdictPass && slices.ContainsFunc(fs, eol.Is) {
		st = core.VerdictWarn
	}
	return core.ScanVerdict{
		Scanner:    name,
		Status:     st,
		Findings:   fs,
		Summary:    summarize(name, fs),
		StartedAt:  start,
		FinishedAt: time.Now(),
	}
}

type Trivy struct{ cfg Config }

func NewTrivy(cfg Config) (*Trivy, error) {
	c, err := cfg.withDefaults("trivy")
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
	wd, err := workDir(t.cfg.TempDir)
	if err != nil {
		return core.ScanVerdict{}, err
	}
	defer func() { _ = os.RemoveAll(wd) }()

	args := append([]string{}, trivyFlags(t.cfg.CacheDir)...)
	switch a.Version.Ref.Format {
	case core.FormatNPM:
		if err := stageNPM(ctx, a, wd, t.cfg.MaxUnpackBytes); err != nil {
			return core.ScanVerdict{}, err
		}
		args = append([]string{"fs"}, append(args, wd)...)
	case core.FormatOCI:
		img := filepath.Join(wd, "image")
		if err := stageOCI(ctx, a, img); err != nil {
			return core.ScanVerdict{}, err
		}
		args = append([]string{"image"}, append(args, "--input", img)...)
	default:
		return core.ScanVerdict{}, fmt.Errorf("%w: trivy does not scan %s", core.ErrInvalid, a.Version.Ref.Format)
	}
	r, err := run(ctx, t.cfg.Binary, args, cleanEnv(wd), wd, t.cfg.MaxOutput)
	if err != nil {
		return core.ScanVerdict{}, err
	}
	if r.exit != 0 {
		return core.ScanVerdict{}, exitError("trivy", r)
	}
	fs, err := parseTrivy(r.stdout)
	if err != nil {
		return core.ScanVerdict{}, err
	}
	for i := range fs {
		fs[i].Location = relTo(wd, fs[i].Location)
	}
	if a.Version.Ref.Format == core.FormatOCI {
		eolFs, err := trivyEOL(r.stdout, a.Version.Ref.Name, time.Now())
		if err != nil {
			return core.ScanVerdict{}, err
		}
		fs = append(eolFs, fs...)
	}
	return finish("trivy", t.cfg, start, fs), nil
}

// UpdateDB refreshes the offline database; it is the only call that uses the network.
func (t *Trivy) UpdateDB(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, t.cfg.Timeout)
	defer cancel()
	wd, err := workDir(t.cfg.TempDir)
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(wd) }()
	r, err := run(ctx, t.cfg.Binary, []string{"image", "--download-db-only", "--quiet", "--disable-telemetry", "--cache-dir", t.cfg.CacheDir},
		append(cleanEnv(wd), "SSL_CERT_DIR=/etc/ssl/certs"), wd, t.cfg.MaxOutput)
	if err != nil {
		return err
	}
	if r.exit != 0 {
		return exitError("trivy db update", r)
	}
	return nil
}

type OSV struct{ cfg Config }

func NewOSV(cfg Config) (*OSV, error) {
	c, err := cfg.withDefaults("osv-scanner")
	if err != nil {
		return nil, err
	}
	return &OSV{c}, nil
}

func (*OSV) Name() string { return "osv" }

func (*OSV) Applies(f core.Format) bool { return f == core.FormatNPM }

func (o *OSV) Scan(ctx context.Context, a core.Artifact) (core.ScanVerdict, error) {
	start := time.Now()
	ctx, cancel := context.WithTimeout(ctx, o.cfg.Timeout)
	defer cancel()
	wd, err := workDir(o.cfg.TempDir)
	if err != nil {
		return core.ScanVerdict{}, err
	}
	defer func() { _ = os.RemoveAll(wd) }()
	if a.Version.Ref.Format != core.FormatNPM {
		return core.ScanVerdict{}, fmt.Errorf("%w: osv does not scan %s", core.ErrInvalid, a.Version.Ref.Format)
	}
	if err := stageNPM(ctx, a, wd, o.cfg.MaxUnpackBytes); err != nil {
		return core.ScanVerdict{}, err
	}
	r, err := run(ctx, o.cfg.Binary, osvScanArgs(wd), cleanEnv(wd, osvCacheEnv+"="+o.cfg.CacheDir), wd, o.cfg.MaxOutput)
	if err != nil {
		return core.ScanVerdict{}, err
	}
	// osv-scanner exits 1 when it found vulnerabilities; other codes are failures.
	if r.exit != 0 && r.exit != 1 {
		return core.ScanVerdict{}, exitError("osv-scanner", r)
	}
	fs, err := parseOSV(r.stdout)
	if err != nil {
		return core.ScanVerdict{}, err
	}
	if r.exit == 1 && len(fs) == 0 {
		return core.ScanVerdict{}, exitError("osv-scanner", r)
	}
	for i := range fs {
		fs[i].Location = relTo(wd, fs[i].Location)
	}
	return finish("osv", o.cfg, start, fs), nil
}

// UpdateDB downloads the npm advisory database by scanning a stub lockfile online.
func (o *OSV) UpdateDB(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, o.cfg.Timeout)
	defer cancel()
	wd, err := workDir(o.cfg.TempDir)
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(wd) }()
	if err := writeSelfLock(wd, "yardlock-db-refresh", "0.0.0"); err != nil {
		return err
	}
	r, err := run(ctx, o.cfg.Binary, osvDownloadArgs(wd),
		append(cleanEnv(wd, osvCacheEnv+"="+o.cfg.CacheDir), "SSL_CERT_DIR=/etc/ssl/certs"), wd, o.cfg.MaxOutput)
	if err != nil {
		return err
	}
	if r.exit != 0 && r.exit != 1 {
		return exitError("osv-scanner db update", r)
	}
	return nil
}

func relTo(base, p string) string {
	if rel, err := filepath.Rel(base, p); err == nil && filepath.IsLocal(rel) {
		return rel
	}
	return p
}
