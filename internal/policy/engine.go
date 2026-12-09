// Package policy implements the rules-file policy engine (core.PolicyEngine).
package policy

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"regexp"
	"slices"
	"sync/atomic"
	"time"

	"github.com/BlackWebWolf/yardlock/internal/core"
)

// BaselineFunc lists the version names of ref currently approved in feed. It is
// only called when a rule uses a bump matcher and PolicyInput.Approved has no
// entry for the feed.
type BaselineFunc func(ctx context.Context, feed core.Feed, ref core.PackageRef) ([]string, error)

type Options struct {
	Logger   *slog.Logger
	Baseline BaselineFunc
	// OnReload is called after every reload attempt; err is nil on success.
	OnReload     func(err error)
	PollInterval time.Duration
	// VerifyScan reports whether a verdict carries a valid signature from a trusted scan key
	// (ADR 0006). When set, a verdict that fails it, or is not bound to the evaluated version's
	// id and pinned digest, is evaluated as VerdictError. Production wiring must set it.
	VerifyScan func(core.ScanVerdict) bool
}

// Engine evaluates the currently loaded rule set; Reload swaps it atomically.
type Engine struct {
	path  string
	opts  Options
	rules atomic.Pointer[RuleSet]
	sum   atomic.Pointer[[32]byte]
}

var _ core.PolicyEngine = (*Engine)(nil)

// NewEngine builds an engine over a fixed rule set (no file, no reload).
func NewEngine(rs *RuleSet, o Options) *Engine {
	e := &Engine{opts: o}
	e.rules.Store(rs)
	return e
}

// Open loads path; a broken initial file is an error.
func Open(path string, o Options) (*Engine, error) {
	e := &Engine{path: path, opts: o}
	if e.opts.Logger == nil {
		e.opts.Logger = slog.Default()
	}
	if err := e.Reload(); err != nil {
		return nil, err
	}
	return e, nil
}

// Validate loads path and returns every problem found; nil means the file is usable.
func Validate(path string) []error {
	data, err := os.ReadFile(path) //nolint:gosec // operator-supplied path
	if err != nil {
		return []error{err}
	}
	_, errs := Compile(data)
	return errs
}

// Reload re-reads the file and swaps the rule set; on any error the old rules stay.
func (e *Engine) Reload() error {
	err := e.reload()
	if e.opts.OnReload != nil {
		e.opts.OnReload(err)
	}
	return err
}

func (e *Engine) reload() error {
	data, err := os.ReadFile(e.path)
	if err != nil {
		return fmt.Errorf("policy: %w", err)
	}
	sum := sha256.Sum256(data)
	rs, errs := Compile(data)
	if len(errs) > 0 {
		e.sum.Store(&sum)
		return fmt.Errorf("policy %s: %w", e.path, errors.Join(errs...))
	}
	e.rules.Store(rs)
	e.sum.Store(&sum)
	return nil
}

// Run polls the file until ctx is done. Content hashing avoids mtime-granularity misses.
func (e *Engine) Run(ctx context.Context) error {
	iv := e.opts.PollInterval
	if iv <= 0 {
		iv = 5 * time.Second
	}
	t := time.NewTicker(iv)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-t.C:
			if !e.changed() {
				continue
			}
			if err := e.Reload(); err != nil {
				e.opts.Logger.Error("policy reload failed, keeping previous rules", "err", err)
			} else {
				e.opts.Logger.Info("policy reloaded", "path", e.path)
			}
		}
	}
}

func (e *Engine) changed() bool {
	data, err := os.ReadFile(e.path)
	if err != nil {
		return e.sum.Load() != nil
	}
	cur := e.sum.Load()
	return cur == nil || *cur != sha256.Sum256(data)
}

// Evaluate applies the first matching rule, then the safety invariants.
func (e *Engine) Evaluate(ctx context.Context, in core.PolicyInput) (core.Outcome, error) {
	if in.Version.State == core.StateRevoked {
		return core.Outcome{
			Kind:    core.OutcomeReject,
			Reasons: []string{"version is revoked"},
			RuleIDs: []string{InvariantRevoked},
		}, nil
	}
	in.Scans = trustedScans(in, e.opts.VerifyScan)
	rs := e.rules.Load()
	m := matcher{in: in, baseline: baselineFor(in, e.opts.Baseline), ctx: ctx}
	if rs.usesBump() && m.baseline == nil {
		return core.Outcome{}, errors.New("policy: rules use bump matchers but no baseline source is configured")
	}
	for i := range rs.rules {
		ok, err := m.match(&rs.rules[i])
		if err != nil {
			return core.Outcome{}, fmt.Errorf("policy: rule %s: %w", rs.rules[i].id, err)
		}
		if ok {
			return applyInvariants(build(&rs.rules[i], in), in), nil
		}
	}
	return applyInvariants(build(&rs.def, in), in), nil
}

const (
	InvariantRevoked     = "invariant:revoked"
	InvariantScanMissing = "invariant:scan-missing"
	InvariantScanFail    = "invariant:scan-fail"
	InvariantScanWarn    = "invariant:scan-warn"
	InvariantScanError   = "invariant:scan-error"
)

func build(r *rule, in core.PolicyInput) core.Outcome {
	reason := r.reason
	if reason == "" {
		reason = "matched rule " + r.id
	}
	o := core.Outcome{Reasons: []string{reason}, RuleIDs: []string{r.id}}
	switch r.action {
	case actAutoApprove:
		o.Kind = core.OutcomeAutoApprove
		switch {
		case r.expiresIn == nil:
			o.ExpiresAt = core.DefaultExpiry(in.Now, []core.Feed{in.Feed})
		case !r.expiresIn.never:
			t := in.Now.Add(r.expiresIn.d)
			o.ExpiresAt = &t
		}
	case actReview:
		o.Kind = core.OutcomeNeedsReview
	case actReject:
		o.Kind = core.OutcomeReject
	case actHold:
		o.Kind = core.OutcomeHold
		until := in.Now
		switch {
		case r.holdFor != nil:
			until = in.Now.Add(r.holdFor.resolve(in.Feed))
		case r.age != nil && r.age.Max != nil && in.Version.UpstreamPublishedAt != nil:
			until = in.Version.UpstreamPublishedAt.Add(r.age.Max.resolve(in.Feed))
		}
		o.Until = &until
	}
	return o
}

// applyInvariants enforces the ADR 0006 verdict mapping over any rule: fail rejects; only pass may
// auto-approve, so warn, error or no verdict at all go to review.
func applyInvariants(o core.Outcome, in core.PolicyInput) core.Outcome {
	has := func(st core.VerdictStatus) bool {
		return slices.ContainsFunc(in.Scans, func(v core.ScanVerdict) bool { return v.Status == st })
	}
	if has(core.VerdictFail) && o.Kind != core.OutcomeReject {
		return core.Outcome{Kind: core.OutcomeReject, Reasons: append(o.Reasons, "a scanner reported fail"),
			RuleIDs: append(o.RuleIDs, InvariantScanFail)}
	}
	if o.Kind != core.OutcomeAutoApprove {
		return o
	}
	downgrade := func(id, why string) core.Outcome {
		o.Kind = core.OutcomeNeedsReview
		o.ExpiresAt = nil
		o.Reasons = append(o.Reasons, why)
		o.RuleIDs = append(o.RuleIDs, id)
		return o
	}
	switch {
	case len(in.Scans) == 0:
		return downgrade(InvariantScanMissing, "auto-approve blocked: no scan results")
	case slices.ContainsFunc(in.Scans, func(v core.ScanVerdict) bool {
		return v.Status != core.VerdictPass && v.Status != core.VerdictWarn
	}):
		return downgrade(InvariantScanError, "auto-approve blocked: a scanner did not produce a verdict")
	case has(core.VerdictWarn):
		return downgrade(InvariantScanWarn, "auto-approve blocked: a scanner reported warn")
	}
	return o
}

// trustedScans downgrades every verdict that verify rejects, or that belongs to another version or
// digest, to VerdictError, so neither rules nor invariants can see it as pass or warn.
func trustedScans(in core.PolicyInput, verify func(core.ScanVerdict) bool) []core.ScanVerdict {
	if verify == nil {
		return in.Scans
	}
	out := make([]core.ScanVerdict, len(in.Scans))
	for i, v := range in.Scans {
		out[i] = v
		bound := in.Version.Digest != "" && v.VersionID == in.Version.ID && v.Digest == in.Version.Digest
		if !bound || !verify(v) {
			out[i].Status = core.VerdictError
			out[i].Summary = "untrusted verdict (unsigned, unknown key or not bound to the pinned digest): " + v.Summary
		}
	}
	return out
}

// baselineFor prefers the approved set the caller supplied over Options.Baseline.
func baselineFor(in core.PolicyInput, fallback BaselineFunc) BaselineFunc {
	vs, ok := in.Approved[in.Feed.Name]
	if !ok {
		return fallback
	}
	names := make([]string, len(vs))
	for i, v := range vs {
		names[i] = v.Name
	}
	return func(context.Context, core.Feed, core.PackageRef) ([]string, error) { return names, nil }
}

type matcher struct {
	ctx      context.Context //nolint:containedctx // short-lived per-evaluation holder
	in       core.PolicyInput
	baseline BaselineFunc
	bump     *bumpKind
}

func (m *matcher) bumpKind() (bumpKind, error) {
	if m.bump == nil {
		names, err := m.baseline(m.ctx, m.in.Feed, m.in.Version.Ref)
		if err != nil {
			return "", fmt.Errorf("baseline lookup: %w", err)
		}
		k := classifyBump(m.in.Version.Name, names)
		m.bump = &k
	}
	return *m.bump, nil
}

func (m *matcher) match(r *rule) (bool, error) {
	v := m.in.Version
	if len(r.formats) > 0 && !slices.Contains(r.formats, v.Ref.Format) {
		return false, nil
	}
	if len(r.feeds) > 0 && !slices.Contains(r.feeds, m.in.Feed.Name) {
		return false, nil
	}
	if len(r.packages) > 0 && !slices.ContainsFunc(r.packages, func(re *regexp.Regexp) bool {
		return re.MatchString(v.Ref.Name)
	}) {
		return false, nil
	}
	if r.pre != nil {
		sv, ok := parseSemver(v.Name)
		if !ok || sv.prerelease() != *r.pre {
			return false, nil
		}
	}
	if len(r.bumps) > 0 {
		k, err := m.bumpKind()
		if err != nil {
			return false, err
		}
		if !slices.Contains(r.bumps, k) {
			return false, nil
		}
	}
	if r.age != nil && !m.matchAge(r.age) {
		return false, nil
	}
	if r.scan != nil && !m.matchScan(r.scan) {
		return false, nil
	}
	return true, nil
}

// An unknown publish time matches no age condition, so it can never satisfy a min-age gate.
func (m *matcher) matchAge(a *ageDoc) bool {
	p := m.in.Version.UpstreamPublishedAt
	if p == nil {
		return false
	}
	age := m.in.Now.Sub(*p)
	if a.Min != nil && age < a.Min.resolve(m.in.Feed) {
		return false
	}
	if a.Max != nil && age >= a.Max.resolve(m.in.Feed) {
		return false
	}
	return true
}

func statusRank(s core.VerdictStatus) int {
	switch s {
	case core.VerdictPass:
		return 0
	case core.VerdictWarn:
		return 1
	case core.VerdictError:
		return 2
	}
	return 3
}

func (m *matcher) matchScan(s *compiledScan) bool {
	var considered []core.ScanVerdict
	for _, v := range m.in.Scans {
		if s.scanner == "" || v.Scanner == s.scanner {
			considered = append(considered, v)
		}
	}
	if s.missing {
		return len(considered) == 0
	}
	if len(considered) == 0 {
		return false
	}
	if len(s.status) > 0 {
		worst := considered[0].Status
		for _, v := range considered {
			if statusRank(v.Status) > statusRank(worst) {
				worst = v.Status
			}
		}
		if !slices.Contains(s.status, worst) {
			return false
		}
	}
	if s.sev != nil {
		maxSev := core.SeverityUnknown
		for _, v := range considered {
			maxSev = max(maxSev, v.MaxSeverity())
		}
		if maxSev < s.sev.min || maxSev > s.sev.max {
			return false
		}
	}
	return true
}
