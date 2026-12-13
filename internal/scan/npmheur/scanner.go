// Package npmheur is a static supply-chain heuristics scanner for npm tarballs.
// It never executes package code.
package npmheur

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/Masterminds/semver/v3"

	"github.com/BlackWebWolf/yardlock/internal/check"
	"github.com/BlackWebWolf/yardlock/internal/core"
)

const Name = "npm-heuristics"

var Check = check.Descriptor{
	Name:    Name,
	Kinds:   []check.Kind{check.KindMalware},
	Formats: []core.Format{core.FormatNPM},
	Doc:     "static supply-chain heuristics on the npm tarball (install scripts, code, typosquats), compared with the previous approved version; never runs package code",
	New: func(d check.Deps) (core.Scanner, error) {
		prev, _ := d.Previous.(PreviousLoader)
		return New(Config{Previous: prev}), nil
	},
}

// PreviousArtifact is the previously approved version of the same package.
// core.Artifact carries no such link, so the worker supplies it through PreviousLoader.
type PreviousArtifact struct {
	Version core.Version
	Open    func(ctx context.Context) (io.ReadCloser, error) // the npm tarball
}

// PreviousLoader returns nil, nil when there is no previous approved version.
type PreviousLoader interface {
	Previous(ctx context.Context, a core.Artifact) (*PreviousArtifact, error)
}

// PackumentSource returns the raw registry packument of a package; ErrNotFound means unavailable.
type PackumentSource interface {
	Packument(ctx context.Context, name string) ([]byte, error)
}

const (
	RuleInstallScript         = "install-script"
	RuleInstallScriptExisting = "install-script-existing"
	RuleInstallScriptNew      = "install-script-new"
	RuleChildProcess          = "child-process"
	RuleEval                  = "eval"
	RuleNetwork               = "network"
	RuleEnvBulk               = "env-bulk"
	RuleSensitiveFile         = "sensitive-file"
	RuleBase64Exec            = "base64-exec"
	RuleObfuscated            = "obfuscated"
	RuleTyposquat             = "typosquat"
	RuleTyposquatNear         = "typosquat-near"
	RuleMaintainerChange      = "maintainer-change"
	RuleRecentPublish         = "recent-publish"
	RuleVersionJump           = "version-jump"
	RuleUnsafePath            = "unsafe-path"

	// A code-rule hit the previous version already had is reported under the rule id plus this suffix.
	ExistingSuffix = "-existing"
)

var defaultSeverity = map[string]core.Severity{
	RuleInstallScript:         core.SeverityMedium,
	RuleInstallScriptExisting: core.SeverityLow,
	RuleInstallScriptNew:      core.SeverityHigh,
	RuleChildProcess:          core.SeverityMedium,
	RuleEval:                  core.SeverityMedium,
	RuleNetwork:               core.SeverityMedium,
	RuleEnvBulk:               core.SeverityMedium,
	RuleSensitiveFile:         core.SeverityHigh,
	RuleBase64Exec:            core.SeverityHigh,
	RuleObfuscated:            core.SeverityMedium,
	RuleTyposquat:             core.SeverityHigh,
	RuleTyposquatNear:         core.SeverityMedium,
	RuleMaintainerChange:      core.SeverityHigh,
	RuleRecentPublish:         core.SeverityMedium,
	RuleVersionJump:           core.SeverityMedium,
	RuleUnsafePath:            core.SeverityCritical,

	RuleChildProcess + ExistingSuffix:  core.SeverityInfo,
	RuleEval + ExistingSuffix:          core.SeverityInfo,
	RuleNetwork + ExistingSuffix:       core.SeverityInfo,
	RuleEnvBulk + ExistingSuffix:       core.SeverityInfo,
	RuleSensitiveFile + ExistingSuffix: core.SeverityLow,
	RuleBase64Exec + ExistingSuffix:    core.SeverityLow,
	RuleObfuscated + ExistingSuffix:    core.SeverityInfo,
}

type Config struct {
	Previous   PreviousLoader  // nil = no comparison
	Packuments PackumentSource // nil = no maintainer/publish signals from the registry
	Limits     Limits
	// Severities overrides per-rule severity by rule id.
	Severities map[string]core.Severity
	// WarnAt is the lowest severity that yields warn (default high).
	WarnAt core.Severity
	// FailAt, when set, yields fail at or above this severity; default never.
	FailAt core.Severity
	// TopPackages overrides the bundled list.
	TopPackages []string
	// MinAge flags versions published more recently (default 24h).
	MinAge time.Duration
	// MaxMajorJump flags a major version jump larger than this (default 5).
	MaxMajorJump uint64
	Now          func() time.Time
}

type Scanner struct {
	cfg   Config
	squat *squatChecker
}

func New(cfg Config) *Scanner {
	if cfg.WarnAt == core.SeverityUnknown {
		cfg.WarnAt = core.SeverityHigh
	}
	if cfg.MinAge <= 0 {
		cfg.MinAge = 24 * time.Hour
	}
	if cfg.MaxMajorJump == 0 {
		cfg.MaxMajorJump = 5
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	top := cfg.TopPackages
	if top == nil {
		top = TopPackages()
	}
	return &Scanner{cfg: cfg, squat: newSquatChecker(top)}
}

func (*Scanner) Name() string { return Name }

func (*Scanner) Applies(f core.Format) bool { return f == core.FormatNPM }

func (s *Scanner) sev(rule string) core.Severity {
	if v, ok := s.cfg.Severities[rule]; ok {
		return v
	}
	return defaultSeverity[rule]
}

func (s *Scanner) Scan(ctx context.Context, a core.Artifact) (core.ScanVerdict, error) {
	start := s.cfg.Now()
	fs, err := s.run(ctx, a)
	if err != nil {
		if ctx.Err() != nil {
			return core.ScanVerdict{}, ctx.Err()
		}
		return core.ScanVerdict{Scanner: Name, Status: core.VerdictError, Summary: err.Error(), StartedAt: start, FinishedAt: s.cfg.Now()}, nil
	}
	v := core.ScanVerdict{Scanner: Name, Findings: fs, StartedAt: start, FinishedAt: s.cfg.Now()}
	top := v.MaxSeverity()
	switch {
	case len(fs) > 0 && s.cfg.FailAt != core.SeverityUnknown && top >= s.cfg.FailAt:
		v.Status = core.VerdictFail
	case len(fs) > 0 && top >= s.cfg.WarnAt:
		v.Status = core.VerdictWarn
	default:
		v.Status = core.VerdictPass
	}
	v.Summary = fmt.Sprintf("%d npm heuristic findings, highest severity %s", len(fs), top)
	return v, nil
}

func openTarball(ctx context.Context, a core.Artifact) (io.ReadCloser, error) {
	for _, f := range a.Files {
		if strings.HasSuffix(f.Path, ".tgz") || strings.HasSuffix(f.Path, ".tar.gz") {
			return a.Open(ctx, f)
		}
	}
	return nil, fmt.Errorf("%w: no npm tarball in artifact", core.ErrInvalid)
}

func analyzeFrom(open func() (io.ReadCloser, error), lim Limits, base *analysis, record bool) (*analysis, error) {
	rc, err := open()
	if err != nil {
		return nil, err
	}
	defer func() { _ = rc.Close() }()
	return analyze(rc, lim, base, record)
}

func (s *Scanner) run(ctx context.Context, a core.Artifact) ([]core.Finding, error) {
	var prev *analysis
	var prevInfo *PreviousArtifact
	var err error
	if s.cfg.Previous != nil {
		prevInfo, err = s.cfg.Previous.Previous(ctx, a)
		if err != nil {
			return nil, fmt.Errorf("previous version: %w", err)
		}
		if prevInfo != nil {
			prev, err = analyzeFrom(func() (io.ReadCloser, error) { return prevInfo.Open(ctx) }, s.cfg.Limits, nil, true)
			// A collected baseline blob only loses the downgrade; everything is then reported as new.
			if errors.Is(err, core.ErrNotFound) {
				prev, err = nil, nil
			}
			if err != nil {
				return nil, fmt.Errorf("previous version %s: %w", prevInfo.Version.Name, err)
			}
		}
	}
	cur, err := analyzeFrom(func() (io.ReadCloser, error) { return openTarball(ctx, a) }, s.cfg.Limits, prev, false)
	if err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	prevName := ""
	if prevInfo != nil {
		prevName = prevInfo.Version.Name
	}
	var fs []core.Finding
	fs = append(fs, s.unsafeFindings(cur)...)
	fs = append(fs, s.scriptFindings(cur, prev, prevName)...)
	fs = append(fs, s.capabilityFindings(cur, prev != nil, prevName)...)
	fs = append(fs, s.squatFindings(a.Version.Ref.Name)...)
	meta, err := s.metaFindings(ctx, a, prevInfo)
	if err != nil {
		return nil, err
	}
	return append(fs, meta...), nil
}

func (s *Scanner) unsafeFindings(cur *analysis) []core.Finding {
	var fs []core.Finding
	for _, p := range cur.unsafe {
		fs = append(fs, core.Finding{
			ID: "npm-" + RuleUnsafePath, Severity: s.sev(RuleUnsafePath), Title: "Tarball entry escapes the package directory",
			Description: "entry skipped, not scanned", Location: p,
		})
	}
	return fs
}

func (s *Scanner) scriptFindings(cur, prev *analysis, prevName string) []core.Finding {
	var fs []core.Finding
	for _, k := range scriptKeys {
		cmd, ok := cur.scripts[k]
		if !ok {
			continue
		}
		rule, desc := RuleInstallScript, fmt.Sprintf("%s script: %s", k, clip(cmd))
		if prev != nil {
			switch old, had := prev.scripts[k]; {
			case !had:
				rule, desc = RuleInstallScriptNew, fmt.Sprintf("new in this version, not in %s: %s script: %s", prevName, k, clip(cmd))
			case old != cmd:
				rule, desc = RuleInstallScriptNew, fmt.Sprintf("new in this version, changed since %s: %s script: %s", prevName, k, clip(cmd))
			default:
				rule, desc = RuleInstallScriptExisting, fmt.Sprintf("present in %s: %s script: %s", prevName, k, clip(cmd))
			}
		}
		fs = append(fs, core.Finding{
			ID: "npm-" + rule, Severity: s.sev(rule), Title: "Install script in package.json",
			Description: desc, Location: "package.json",
		})
	}
	return fs
}

var capabilityTitle = []struct{ rule, title string }{
	{RuleChildProcess, "Uses child_process"},
	{RuleEval, "Uses eval or new Function"},
	{RuleNetwork, "Makes network requests"},
	{RuleEnvBulk, "Reads the whole process environment"},
	{RuleSensitiveFile, "Reads credential or environment files"},
	{RuleBase64Exec, "Decodes base64 near code execution"},
	{RuleObfuscated, "Large high-entropy line outside dist"},
}

func (s *Scanner) capabilityFindings(cur *analysis, compared bool, prevName string) []core.Finding {
	var fs []core.Finding
	for _, c := range capabilityTitle {
		for _, h := range cur.signals[c.rule] {
			rule, desc := c.rule, "no previous approved version to compare against"
			switch {
			case h.Prior:
				rule, desc = c.rule+ExistingSuffix, "present in "+prevName
			case compared:
				desc = "new in this version, not in " + prevName
			}
			fs = append(fs, core.Finding{
				ID: "npm-" + rule, Severity: s.sev(rule), Title: c.title,
				Description: desc, Location: fmt.Sprintf("%s:%d", h.File, h.Line),
			})
		}
	}
	return fs
}

func (s *Scanner) squatFindings(name string) []core.Finding {
	var fs []core.Finding
	for _, q := range s.squat.check(name) {
		rule := RuleTyposquatNear
		if q.Strong {
			rule = RuleTyposquat
		}
		fs = append(fs, core.Finding{
			ID: "npm-" + rule, Severity: s.sev(rule), Title: "Name resembles a popular package",
			Description: fmt.Sprintf("%s is a %s of %s", name, q.Kind, q.Target), Location: "name",
		})
	}
	return fs
}

type person struct {
	Name string `json:"name"`
}

type packument struct {
	Time     map[string]string `json:"time"`
	Versions map[string]struct {
		Maintainers []person `json:"maintainers"`
	} `json:"versions"`
}

func (p packument) maintainers(version string) []string {
	var out []string
	for _, m := range p.Versions[version].Maintainers {
		out = append(out, m.Name)
	}
	sort.Strings(out)
	return slices.Compact(out)
}

func (s *Scanner) metaFindings(ctx context.Context, a core.Artifact, prev *PreviousArtifact) ([]core.Finding, error) {
	var fs []core.Finding
	published := a.Version.UpstreamPublishedAt
	if s.cfg.Packuments != nil {
		raw, err := s.cfg.Packuments.Packument(ctx, a.Version.Ref.Name)
		switch {
		case errors.Is(err, core.ErrNotFound):
		case err != nil:
			return nil, fmt.Errorf("packument: %w", err)
		default:
			var p packument
			if err := json.Unmarshal(raw, &p); err != nil {
				return nil, fmt.Errorf("packument: %w", err)
			}
			if t, err := time.Parse(time.RFC3339, p.Time[a.Version.Name]); err == nil {
				published = &t
			}
			if prev != nil {
				if f, ok := s.maintainerFinding(p, a.Version.Name, prev.Version.Name); ok {
					fs = append(fs, f)
				}
			}
		}
	}
	if published != nil && s.cfg.Now().Sub(*published) < s.cfg.MinAge {
		fs = append(fs, core.Finding{
			ID: "npm-" + RuleRecentPublish, Severity: s.sev(RuleRecentPublish), Title: "Version published very recently",
			Description: "published " + published.UTC().Format(time.RFC3339), Location: "version",
		})
	}
	if prev != nil {
		if f, ok := s.jumpFinding(a.Version.Name, prev.Version.Name); ok {
			fs = append(fs, f)
		}
	}
	return fs, nil
}

func (s *Scanner) maintainerFinding(p packument, cur, prev string) (core.Finding, bool) {
	now, before := p.maintainers(cur), p.maintainers(prev)
	if len(now) == 0 || len(before) == 0 || slices.Equal(now, before) {
		return core.Finding{}, false
	}
	var added, removed []string
	for _, m := range now {
		if !slices.Contains(before, m) {
			added = append(added, m)
		}
	}
	for _, m := range before {
		if !slices.Contains(now, m) {
			removed = append(removed, m)
		}
	}
	return core.Finding{
		ID: "npm-" + RuleMaintainerChange, Severity: s.sev(RuleMaintainerChange), Title: "Maintainer set changed",
		Description: fmt.Sprintf("added: %v; removed: %v", added, removed), Location: "packument",
	}, true
}

func (s *Scanner) jumpFinding(cur, prev string) (core.Finding, bool) {
	c, err1 := semver.NewVersion(cur)
	p, err2 := semver.NewVersion(prev)
	if err1 != nil || err2 != nil || c.Major() <= p.Major()+s.cfg.MaxMajorJump {
		return core.Finding{}, false
	}
	return core.Finding{
		ID: "npm-" + RuleVersionJump, Severity: s.sev(RuleVersionJump), Title: "Large version jump",
		Description: fmt.Sprintf("%s follows %s", cur, prev), Location: "version",
	}, true
}

func clip(s string) string {
	if len(s) > 200 {
		return s[:200] + "..."
	}
	return s
}
