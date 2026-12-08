package vuln

import (
	"fmt"
	"time"

	"github.com/BlackWebWolf/yardlock/internal/core"
)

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

func (t Thresholds) withDefaults() Thresholds {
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
	t = t.withDefaults()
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

func (c Config) withDefaults(bin string) (Config, error) {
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
	c.Thresholds = c.Thresholds.withDefaults()
	return c, nil
}

func normalizeSeverity(s core.Severity) core.Severity {
	if s == core.SeverityUnknown {
		return core.SeverityHigh
	}
	return s
}
