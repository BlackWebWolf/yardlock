package vuln

import (
	"fmt"
	"time"

	"github.com/BlackWebWolf/yardlock/internal/check"
	"github.com/BlackWebWolf/yardlock/internal/core"
)

// SettingCacheDir is the offline database root shared by the CLI checks; each keeps its own layout under it.
const SettingCacheDir = "VULN_CACHE_DIR"

// Settings declares the binary, cache and threshold settings of a CLI check: <PREFIX>_BINARY,
// <PREFIX>_FAIL_SEVERITY and <PREFIX>_WARN_SEVERITY (critical, high, medium, low, info or none).
func Settings(prefix, bin string) []check.Setting {
	return []check.Setting{
		{Key: prefix + "_BINARY", Default: bin, Doc: "path or PATH name of the " + bin + " binary"},
		{Key: SettingCacheDir, Doc: "offline vulnerability database root (required)"},
		{Key: prefix + "_FAIL_SEVERITY", Default: "critical", Doc: "lowest finding severity that fails the verdict; none disables"},
		{Key: prefix + "_WARN_SEVERITY", Default: "high", Doc: "lowest finding severity that warns; none disables"},
	}
}

// ParseThreshold reads a threshold setting; "none" disables it.
func ParseThreshold(s string) (core.Severity, error) {
	if s == "none" {
		return core.SeverityCritical + 1, nil
	}
	v, err := core.ParseSeverity(s)
	if err != nil || v == core.SeverityUnknown {
		return 0, fmt.Errorf("%w: severity threshold %q: want critical, high, medium, low, info or none", core.ErrInvalid, s)
	}
	return v, nil
}

// ConfigFrom builds a Config from the settings declared by Settings(prefix, ...).
func ConfigFrom(d check.Deps, prefix string) (Config, error) {
	fail, err := ParseThreshold(d.Setting(prefix + "_FAIL_SEVERITY"))
	if err != nil {
		return Config{}, err
	}
	warn, err := ParseThreshold(d.Setting(prefix + "_WARN_SEVERITY"))
	if err != nil {
		return Config{}, err
	}
	return Config{Binary: d.Setting(prefix + "_BINARY"), CacheDir: d.Setting(SettingCacheDir), Thresholds: Thresholds{Fail: fail, Warn: warn}}, nil
}

const (
	DefaultTimeout        = 4 * time.Minute
	DefaultMaxOutput      = 32 << 20
	DefaultMaxUnpackBytes = 512 << 20
	maxUnpackFiles        = 50000
)

// Thresholds maps the highest finding severity to a verdict. Zero values select the
// defaults (fail at critical, warn at high); set a threshold above critical to disable it.
type Thresholds struct {
	Fail core.Severity
	Warn core.Severity
}

func (t Thresholds) WithDefaults() Thresholds {
	if t.Fail == core.SeverityUnknown {
		t.Fail = core.SeverityCritical
	}
	if t.Warn == core.SeverityUnknown {
		t.Warn = core.SeverityHigh
	}
	return t
}

// Status returns the verdict for the findings; unknown severities were already raised to high.
func (t Thresholds) Status(fs []core.Finding) core.VerdictStatus {
	t = t.WithDefaults()
	top := core.SeverityUnknown
	for _, f := range fs {
		top = max(top, f.Severity)
	}
	switch {
	case len(fs) == 0:
		return core.VerdictPass
	case top >= t.Fail:
		return core.VerdictFail
	case top >= t.Warn:
		return core.VerdictWarn
	}
	return core.VerdictPass
}

type Config struct {
	// Binary is a path or a name resolved on PATH.
	Binary string
	// CacheDir holds the offline vulnerability database.
	CacheDir string
	// Timeout bounds one CLI run; its whole process group is killed on expiry.
	Timeout time.Duration
	// MaxOutput caps CLI stdout in bytes.
	MaxOutput int64
	// MaxUnpackBytes caps the unpacked size of an npm tarball.
	MaxUnpackBytes int64
	// TempDir is where per-scan work directories are created; empty means os.TempDir.
	TempDir    string
	Thresholds Thresholds
}

func (c Config) WithDefaults(bin string) (Config, error) {
	if c.Binary == "" {
		c.Binary = bin
	}
	if c.CacheDir == "" {
		return c, fmt.Errorf("%w: %s cache dir not configured", core.ErrInvalid, bin)
	}
	if c.Timeout <= 0 {
		c.Timeout = DefaultTimeout
	}
	if c.MaxOutput <= 0 {
		c.MaxOutput = DefaultMaxOutput
	}
	if c.MaxUnpackBytes <= 0 {
		c.MaxUnpackBytes = DefaultMaxUnpackBytes
	}
	c.Thresholds = c.Thresholds.WithDefaults()
	return c, nil
}

func NormalizeSeverity(s core.Severity) core.Severity {
	if s == core.SeverityUnknown {
		return core.SeverityHigh
	}
	return s
}
