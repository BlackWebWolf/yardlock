// Package grype is the Anchore Grype vulnerability check: offline scan of npm packages and OCI images against a
// database refreshed by `grype db update` into <VULN_CACHE_DIR>/grype.
package grype

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/BlackWebWolf/yardlock/internal/check"
	"github.com/BlackWebWolf/yardlock/internal/core"
	"github.com/BlackWebWolf/yardlock/internal/scan/eol"
	"github.com/BlackWebWolf/yardlock/internal/scan/vuln"
)

const Name = "grype"

var Check = check.Descriptor{
	Name:    Name,
	Kinds:   []check.Kind{check.KindVulnerability},
	Formats: []core.Format{core.FormatNPM, core.FormatOCI},
	Settings: append(vuln.Settings("GRYPE", "grype"),
		check.Setting{Key: "GRYPE_DB_MAX_AGE", Default: "120h", Doc: "refuse a database built longer ago than this; 0 disables the check"}),
	Binaries: []string{"GRYPE_BINARY"},
	Doc:      "Grype offline vulnerability scan; also reports an end-of-life distro (eol.os)",
	New: func(d check.Deps) (core.Scanner, error) {
		return fromDeps(d)
	},
	UpdateDB: func(ctx context.Context, d check.Deps) error {
		s, err := fromDeps(d)
		if err != nil {
			return err
		}
		return s.UpdateDB(ctx)
	},
}

func fromDeps(d check.Deps) (*Scanner, error) {
	c, err := vuln.ConfigFrom(d, "GRYPE")
	if err != nil {
		return nil, err
	}
	age, err := time.ParseDuration(d.Setting("GRYPE_DB_MAX_AGE"))
	if err != nil || age < 0 {
		return nil, fmt.Errorf("%w: GRYPE_DB_MAX_AGE %q", core.ErrInvalid, d.Setting("GRYPE_DB_MAX_AGE"))
	}
	return New(c, age)
}

type Scanner struct {
	cfg    vuln.Config
	maxAge time.Duration
}

// New builds the check; maxAge 0 accepts a database of any age.
func New(cfg vuln.Config, maxAge time.Duration) (*Scanner, error) {
	c, err := cfg.WithDefaults("grype")
	if err != nil {
		return nil, err
	}
	return &Scanner{cfg: c, maxAge: maxAge}, nil
}

func (*Scanner) Name() string { return Name }

func (*Scanner) Applies(f core.Format) bool { return f == core.FormatNPM || f == core.FormatOCI }

func (s *Scanner) dbDir() string { return filepath.Join(s.cfg.CacheDir, "grype") }

// env pins grype to the offline database and an empty config file, so nothing from HOME or the work dir is read.
func (s *Scanner) env(wd string, scan bool) ([]string, string, error) {
	conf := filepath.Join(wd, "grype.yaml")
	if err := os.WriteFile(conf, nil, 0o600); err != nil {
		return nil, "", err
	}
	env := vuln.CleanEnv(wd, "GRYPE_DB_CACHE_DIR="+s.dbDir(), "GRYPE_CHECK_FOR_APP_UPDATE=false")
	if scan {
		env = append(env, "GRYPE_DB_AUTO_UPDATE=false", "GRYPE_DB_VALIDATE_BY_HASH_ON_START=false")
		if s.maxAge > 0 {
			env = append(env, "GRYPE_DB_VALIDATE_AGE=true", "GRYPE_DB_MAX_ALLOWED_BUILT_AGE="+s.maxAge.String())
		} else {
			env = append(env, "GRYPE_DB_VALIDATE_AGE=false")
		}
	} else {
		env = append(env, "SSL_CERT_DIR=/etc/ssl/certs")
	}
	return env, conf, nil
}

func (s *Scanner) Scan(ctx context.Context, a core.Artifact) (core.ScanVerdict, error) {
	start := time.Now()
	ctx, cancel := context.WithTimeout(ctx, s.cfg.Timeout)
	defer cancel()
	wd, err := vuln.WorkDir(s.cfg.TempDir)
	if err != nil {
		return core.ScanVerdict{}, err
	}
	defer func() { _ = os.RemoveAll(wd) }()
	env, conf, err := s.env(wd, true)
	if err != nil {
		return core.ScanVerdict{}, err
	}
	var target string
	switch a.Version.Ref.Format {
	case core.FormatNPM:
		src := filepath.Join(wd, "src")
		if err := vuln.StageNPM(ctx, a, src, s.cfg.MaxUnpackBytes); err != nil {
			return core.ScanVerdict{}, err
		}
		target = "dir:" + src
	case core.FormatOCI:
		img := filepath.Join(wd, "image")
		if err := vuln.StageOCI(ctx, a, img); err != nil {
			return core.ScanVerdict{}, err
		}
		target = "oci-dir:" + img
	default:
		return core.ScanVerdict{}, fmt.Errorf("%w: grype does not scan %s", core.ErrInvalid, a.Version.Ref.Format)
	}
	r, err := vuln.Run(ctx, s.cfg.Binary, []string{"-c", conf, "-o", "json", "-q", target}, env, wd, s.cfg.MaxOutput)
	if err != nil {
		return core.ScanVerdict{}, err
	}
	if r.Exit != 0 {
		return core.ScanVerdict{}, vuln.ExitError("grype", r)
	}
	fs, err := Parse(r.Stdout, a.Version.Ref.Name)
	if err != nil {
		return core.ScanVerdict{}, err
	}
	return vuln.Finish(Name, s.cfg, start, fs), nil
}

// UpdateDB downloads the database into <cache>/grype; it is the only call that uses the network.
func (s *Scanner) UpdateDB(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, s.cfg.Timeout)
	defer cancel()
	wd, err := vuln.WorkDir(s.cfg.TempDir)
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(wd) }()
	if err := os.MkdirAll(s.dbDir(), 0o755); err != nil { //nolint:gosec // shared read-only by the scan worker
		return err
	}
	env, conf, err := s.env(wd, false)
	if err != nil {
		return err
	}
	r, err := vuln.Run(ctx, s.cfg.Binary, []string{"-c", conf, "db", "update"}, env, wd, s.cfg.MaxOutput)
	if err != nil {
		return err
	}
	if r.Exit != 0 {
		return vuln.ExitError("grype db update", r)
	}
	return nil
}

type report struct {
	Matches []struct {
		Vulnerability struct {
			ID          string `json:"id"`
			DataSource  string `json:"dataSource"`
			Severity    string `json:"severity"`
			URLs        []string
			Description string `json:"description"`
			Fix         struct {
				Versions []string `json:"versions"`
			} `json:"fix"`
		} `json:"vulnerability"`
		Artifact struct {
			Name      string `json:"name"`
			Version   string `json:"version"`
			Locations []struct {
				Path string `json:"path"`
			} `json:"locations"`
		} `json:"artifact"`
	} `json:"matches"`
	AlertsByPackage []struct {
		Alerts []struct {
			Type     string `json:"type"`
			Metadata struct {
				Name    string `json:"name"`
				Version string `json:"version"`
			} `json:"metadata"`
		} `json:"alerts"`
	} `json:"alertsByPackage"`
}

func severity(s string) core.Severity {
	if strings.EqualFold(s, "negligible") {
		return core.SeverityInfo
	}
	return vuln.NormalizeSeverity(vuln.ParseLevel(s))
}

// Parse turns grype JSON into findings; a distro-eol alert becomes one eol.os finding located at repo.
func Parse(b []byte, repo string) ([]core.Finding, error) {
	var r report
	if err := json.Unmarshal(b, &r); err != nil {
		return nil, fmt.Errorf("grype output: %w", err)
	}
	var out []core.Finding
	for _, m := range r.Matches {
		v, art := m.Vulnerability, m.Artifact
		url := v.DataSource
		if url == "" && len(v.URLs) > 0 {
			url = v.URLs[0]
		}
		loc := ""
		if len(art.Locations) > 0 {
			loc = strings.TrimPrefix(art.Locations[0].Path, "/")
		}
		out = append(out, core.Finding{
			ID:          v.ID,
			Severity:    severity(v.Severity),
			Title:       fmt.Sprintf("%s@%s: %s", art.Name, art.Version, v.ID),
			Description: vuln.Trim(v.Description),
			Location:    loc,
			FixedIn:     strings.Join(v.Fix.Versions, ", "),
			URL:         url,
		})
	}
	vuln.SortFindings(out)
	for _, p := range r.AlertsByPackage {
		for _, al := range p.Alerts {
			if al.Type == "distro-eol" {
				return append([]core.Finding{eol.OS(al.Metadata.Name, al.Metadata.Version, repo)}, out...), nil
			}
		}
	}
	return out, nil
}
