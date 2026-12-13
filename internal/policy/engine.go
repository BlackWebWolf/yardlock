// Package policy implements the rules-file policy engine (core.PolicyEngine).
package policy

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"os"
	"regexp"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/BlackWebWolf/yardlock/internal/check"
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
	// Checks validates required_scanners and maps check names to kinds; nil = built-in checks.
	Checks *check.Registry
	// Formats are the enabled formats; required_scanners must have an entry for each. nil = every format.
	Formats []core.Format
}

// Engine evaluates the currently loaded rule set; Reload swaps it atomically.
type Engine struct {
	path  string
	opts  Options
	rules atomic.Pointer[RuleSet]
	sum   atomic.Pointer[[32]byte]
}

var (
	_ core.PolicyEngine     = (*Engine)(nil)
	_ core.ScanRequirements = (*Engine)(nil)
)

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

// Validate loads path and returns every problem found against the built-in checks; nil means the file is usable.
func Validate(path string) []error {
	data, err := os.ReadFile(path) //nolint:gosec // operator-supplied path
	if err != nil {
		return []error{err}
	}
	_, errs := CompileFile(data)
	return errs
}

// Reload re-reads the file and swaps the rule set; on any error the old rules stay.
func (e *Engine) Reload() error {
	data, err := os.ReadFile(e.path)
	if err != nil {
		err = fmt.Errorf("policy: %w", err)
	} else {
		err = e.load(data)
	}
	if e.opts.OnReload != nil {
		e.opts.OnReload(err)
	}
	return err
}

func (e *Engine) load(data []byte) error {
	sum := sha256.Sum256(data)
	rs, errs := CompileFileWith(data, e.opts.Checks, e.opts.Formats)
	if len(errs) > 0 {
		e.sum.Store(&sum)
		return fmt.Errorf("policy %s: %w", e.path, errors.Join(errs...))
	}
	e.rules.Store(rs)
	e.sum.Store(&sum)
	return nil
}

// Run polls the file until ctx is done. A change loads only once two polls read the same bytes: an in-place write
// can be read half done, and a truncated policy may still compile with rules missing.
func (e *Engine) Run(ctx context.Context) error {
	iv := e.opts.PollInterval
	if iv <= 0 {
		iv = 5 * time.Second
	}
	t := time.NewTicker(iv)
	defer t.Stop()
	var pending *[32]byte
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-t.C:
			pending = e.poll(pending)
		}
	}
}

// poll is one Run tick: it returns the hash of a change seen once and not yet loaded.
func (e *Engine) poll(pending *[32]byte) *[32]byte {
	data, err := os.ReadFile(e.path)
	if err != nil {
		if e.sum.Load() != nil {
			e.reportReload(fmt.Errorf("policy: %w", err))
		}
		return nil
	}
	sum := sha256.Sum256(data)
	if cur := e.sum.Load(); cur != nil && *cur == sum {
		return nil
	}
	if pending == nil || *pending != sum {
		return &sum
	}
	e.reportReload(e.load(data))
	return nil
}

func (e *Engine) reportReload(err error) {
	if e.opts.OnReload != nil {
		e.opts.OnReload(err)
	}
	if err != nil {
		e.opts.Logger.Error("policy reload failed, keeping previous rules", "err", err)
	} else {
		e.opts.Logger.Info("policy reloaded", "path", e.path)
	}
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
	eol := eolFindings(in, e.opts.VerifyScan)
	in.Scans = trustedScans(in, e.opts.VerifyScan)
	rs := e.rules.Load()
	m := matcher{in: in, baseline: baselineFor(in, e.opts.Baseline), ctx: ctx, kind: rs.requestKind(in)}
	if rs.usesBump() && m.baseline == nil {
		return core.Outcome{}, errors.New("policy: rules use bump matchers but no baseline source is configured")
	}
	r := &rs.def
	for i := range rs.rules {
		ok, err := m.match(&rs.rules[i])
		if err != nil {
			return core.Outcome{}, fmt.Errorf("policy: rule %s: %w", rs.rules[i].id, err)
		}
		if ok {
			r = &rs.rules[i]
			break
		}
	}
	o := applyInvariants(build(r, in), in)
	if len(eol) > 0 && rs.feeds[in.Feed.Name].eolFail && o.Kind != core.OutcomeReject {
		o = core.Outcome{Kind: core.OutcomeReject, Reasons: append(o.Reasons, "end of life: "+strings.Join(eol, "; ")),
			RuleIDs: append(o.RuleIDs, RuleEOL)}
	}
	f := in.Version.Ref.Format
	return checkRequired(o, in, rs.Requirements(f, in.Feed.Name), rs.unconfigured(f, in.Feed.Name), rs.checks), nil
}

// Requirements are the loaded rule set's required checks for format f and feed.
func (e *Engine) Requirements(f core.Format, feed string) []Requirement {
	return e.rules.Load().Requirements(f, feed)
}

// Checks is the registry the loaded rule set was validated against.
func (e *Engine) Checks() *check.Registry { return e.rules.Load().checks }

// UnmetRequirements implements core.ScanRequirements for the loaded rule set.
func (e *Engine) UnmetRequirements(f core.Format, feed string, ran map[string]core.VerdictStatus) []string {
	rs := e.rules.Load()
	if rs.unconfigured(f, feed) {
		return []string{noEntry(f)}
	}
	var out []string
	for _, q := range rs.Requirements(f, feed) {
		if !q.met(q.SatisfiedBy(rs.checks, ran)) {
			out = append(out, q.String())
		}
	}
	return out
}

const (
	InvariantRevoked     = "invariant:revoked"
	InvariantScanMissing = "invariant:scan-missing"
	InvariantScanFail    = "invariant:scan-fail"
	InvariantScanWarn    = "invariant:scan-warn"
	InvariantScanError   = "invariant:scan-error"
	// InvariantHumanRejected: the latest decision a person took on the version rejects it.
	InvariantHumanRejected = "invariant:human-rejected"
	// RuleRequiredMissing: a check or kind the policy requires for the format and feed has no verdict (F11).
	RuleRequiredMissing = core.RuleRequiredMissing
	// RuleEOL: the feed rejects end-of-life findings (eol: fail).
	RuleEOL = "scan.eol"
)

// noEntry is the unmet requirement of a format the deployed policy has no required_scanners entry for.
func noEntry(f core.Format) string { return "required_scanners." + string(f) + " (no entry)" }

// checkRequired blocks auto-approval while a requirement has no trusted verdict, or the format has no
// required_scanners entry in a deployed policy (unconfigured), and records which check met each.
func checkRequired(o core.Outcome, in core.PolicyInput, reqs []Requirement, unconfigured bool, reg *check.Registry) core.Outcome {
	ran := core.ScannerStatuses(in.Scans)
	var missing, required, done []string
	if unconfigured {
		missing = append(missing, noEntry(in.Version.Ref.Format))
		required = append(required, noEntry(in.Version.Ref.Format))
	}
	for _, q := range reqs {
		by := q.SatisfiedBy(reg, ran)
		if !q.met(by) {
			missing = append(missing, q.String())
			required = append(required, q.String())
			continue
		}
		required = append(required, q.String()+" (by "+strings.Join(by, ", ")+")")
	}
	for _, n := range slices.Sorted(maps.Keys(ran)) {
		done = append(done, n+"="+string(ran[n]))
	}
	checked := "checked: " + orNone(done) + "; required: " + orNone(required)
	if len(missing) > 0 {
		checked += "; missing: " + strings.Join(missing, ", ")
	}
	if !slices.ContainsFunc(slices.Collect(maps.Keys(ran)), func(n string) bool { return reg.HasKind(n, check.KindVulnerability) }) {
		checked += "; no vulnerability scan"
	}
	o.Reasons = append(o.Reasons, checked)
	if len(missing) > 0 && o.Kind == core.OutcomeAutoApprove {
		o.Kind, o.ExpiresAt = core.OutcomeNeedsReview, nil
		o.Reasons = append(o.Reasons, "auto-approve blocked: required scanners missing: "+strings.Join(missing, ", "))
		o.RuleIDs = append(o.RuleIDs, RuleRequiredMissing)
	}
	return o
}

func orNone(s []string) string {
	if len(s) == 0 {
		return "none"
	}
	return strings.Join(s, ", ")
}

// eolFindings lists the end-of-life findings ("eol.*") of trusted verdicts, one per finding id and location, so the
// eol check and a vulnerability check reporting the same distro count once.
func eolFindings(in core.PolicyInput, verify func(core.ScanVerdict) bool) []string {
	var out []string
	seen := map[[2]string]bool{}
	for _, v := range in.Scans {
		if !trusted(in, v, verify) {
			continue
		}
		for _, f := range v.Findings {
			key := [2]string{f.ID, f.Location}
			if strings.HasPrefix(f.ID, "eol.") && !seen[key] {
				seen[key] = true
				out = append(out, f.Title)
			}
		}
	}
	return out
}

func trusted(in core.PolicyInput, v core.ScanVerdict, verify func(core.ScanVerdict) bool) bool {
	if verify == nil {
		return true
	}
	return in.Version.Digest != "" && v.VersionID == in.Version.ID && v.Digest == in.Version.Digest && verify(v)
}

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
// auto-approve, so warn, error or no verdict at all go to review. A version a person rejected last goes to
// review as well.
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
	case in.HumanRejection != nil:
		return downgrade(InvariantHumanRejected, humanRejected(in.HumanRejection))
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

func humanRejected(d *core.Decision) string {
	why := "auto-approve blocked: rejected by " + d.Decider.Subject + " on " + d.DecidedAt.UTC().Format(time.DateOnly)
	if d.Reason != "" {
		why += " (" + d.Reason + ")"
	}
	return why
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
		if !trusted(in, v, verify) {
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
	kind     core.RequestKind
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
	if len(r.kinds) > 0 && !slices.Contains(r.kinds, m.kind) {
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
