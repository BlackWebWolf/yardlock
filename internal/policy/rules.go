package policy

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/BlackWebWolf/yardlock/internal/check"
	"github.com/BlackWebWolf/yardlock/internal/check/builtin"
	"github.com/BlackWebWolf/yardlock/internal/core"
)

const DefaultRuleID = "default"

type fileDoc struct {
	RequiredScanners map[string][]reqDoc `yaml:"required_scanners"`
	Feeds            map[string]feedDoc  `yaml:"feeds"`
	Rules            []ruleDoc           `yaml:"rules"`
	Default          *ruleDoc            `yaml:"default"`
}

type feedDoc struct {
	RequiredScanners map[string][]reqDoc `yaml:"required_scanners"`
	EOL              string              `yaml:"eol"`
	Seed             *seedDoc            `yaml:"seed"`
}

// seedDoc admits seed requests into the feed for `when.kind: [seed]`: filed by a member of one of Groups and/or
// before the end of Until (UTC date or RFC 3339 time). Without a gate a seed request is evaluated as normal.
type seedDoc struct {
	Groups []string `yaml:"groups"`
	Until  string   `yaml:"until"`
}

// reqDoc is a required_scanners entry: a kind or check name ("vulnerability", "trivy"), or {<kind>: {min: N}}.
type reqDoc struct {
	token string
	min   int
}

func (r *reqDoc) UnmarshalYAML(n *yaml.Node) error {
	if n.Kind == yaml.ScalarNode {
		return n.Decode(&r.token)
	}
	var m map[string]struct {
		Min int `yaml:"min"`
	}
	if err := n.Decode(&m); err != nil || len(m) != 1 {
		return fmt.Errorf("line %d: want a kind or check name, or {<kind>: {min: N}}", n.Line)
	}
	for k, v := range m {
		r.token, r.min = k, v.Min
		if r.min < 1 {
			return fmt.Errorf("line %d: %s: min must be at least 1", n.Line, k)
		}
	}
	return nil
}

// Requirement is one entry of required_scanners: an exact check Name, or at least Min checks of Kind.
type Requirement struct {
	Name string
	Kind check.Kind
	Min  int
}

func (q Requirement) String() string {
	switch {
	case q.Name != "":
		return q.Name
	case q.Min > 1:
		return fmt.Sprintf("%s (min %d)", q.Kind, q.Min)
	}
	return string(q.Kind)
}

// SatisfiedBy lists the checks in ran that count toward q, sorted; q is met by at least max(Min, 1) of them.
func (q Requirement) SatisfiedBy(reg *check.Registry, ran map[string]core.VerdictStatus) []string {
	var out []string
	for _, n := range slices.Sorted(maps.Keys(ran)) {
		if (q.Name != "" && n == q.Name) || (q.Name == "" && reg.HasKind(n, q.Kind)) {
			out = append(out, n)
		}
	}
	return out
}

func (q Requirement) met(by []string) bool { return len(by) >= max(q.Min, 1) }

var allFormats = []core.Format{core.FormatTerraform, core.FormatNPM, core.FormatOCI, core.FormatRaw, core.FormatGo, core.FormatTerraformModule, core.FormatHelm}

type ruleDoc struct {
	ID        string  `yaml:"id"`
	When      whenDoc `yaml:"when"`
	Action    string  `yaml:"action"`
	Reason    string  `yaml:"reason"`
	ExpiresIn *expiry `yaml:"expires_in"`
	HoldFor   *rawDur `yaml:"hold_for"`
}

type whenDoc struct {
	Format     []string `yaml:"format"`
	Feed       []string `yaml:"feed"`
	Package    []string `yaml:"package"`
	Bump       []string `yaml:"bump"`
	Kind       []string `yaml:"kind"`
	Prerelease *bool    `yaml:"prerelease"`
	Age        *ageDoc  `yaml:"age"`
	Scan       *scanDoc `yaml:"scan"`
}

type ageDoc struct {
	Min *rawDur `yaml:"min"`
	Max *rawDur `yaml:"max"`
}

type scanDoc struct {
	Scanner     string    `yaml:"scanner"`
	Status      []string  `yaml:"status"`
	MaxSeverity *sevRange `yaml:"max_severity"`
	Missing     bool      `yaml:"missing"`
}

type sevRange struct {
	Min string `yaml:"min"`
	Max string `yaml:"max"`
}

// rawDur is a duration ("7d", "2w", "36h") or the literal "feed" (the feed's MinReleaseAge).
type rawDur struct {
	d    time.Duration
	feed bool
}

func (r *rawDur) UnmarshalYAML(n *yaml.Node) error {
	var s string
	if err := n.Decode(&s); err != nil {
		return err
	}
	if s == "feed" {
		r.feed = true
		return nil
	}
	d, err := parseDuration(s)
	if err != nil {
		return err
	}
	r.d = d
	return nil
}

func (r rawDur) resolve(f core.Feed) time.Duration {
	if r.feed {
		return f.MinReleaseAge
	}
	return r.d
}

// expiry is a duration or "never" (explicitly no expiry).
type expiry struct {
	d     time.Duration
	never bool
}

func (e *expiry) UnmarshalYAML(n *yaml.Node) error {
	var s string
	if err := n.Decode(&s); err != nil {
		return err
	}
	if s == "never" {
		e.never = true
		return nil
	}
	d, err := parseDuration(s)
	if err != nil {
		return err
	}
	if d <= 0 {
		return errors.New("expires_in must be positive")
	}
	e.d = d
	return nil
}

var durRE = regexp.MustCompile(`^(\d+)([dw])$`)

func parseDuration(s string) (time.Duration, error) {
	if m := durRE.FindStringSubmatch(s); m != nil {
		n, err := strconv.Atoi(m[1])
		if err != nil {
			return 0, fmt.Errorf("duration %q: %w", s, err)
		}
		unit := 24 * time.Hour
		if m[2] == "w" {
			unit *= 7
		}
		return time.Duration(n) * unit, nil
	}
	d, err := time.ParseDuration(s)
	if err != nil || d < 0 {
		return 0, fmt.Errorf("duration %q: want forms like 36h, 7d, 2w", s)
	}
	return d, nil
}

type action string

const (
	actAutoApprove action = "auto-approve"
	actReview      action = "review"
	actReject      action = "reject"
	actHold        action = "hold"
)

type sevBounds struct{ min, max core.Severity }

type rule struct {
	id        string
	reason    string
	action    action
	expiresIn *expiry
	holdFor   *rawDur

	formats  []core.Format
	feeds    []string
	packages []*regexp.Regexp
	bumps    []bumpKind
	kinds    []core.RequestKind
	pre      *bool
	age      *ageDoc
	scan     *compiledScan
}

type compiledScan struct {
	scanner string
	status  []core.VerdictStatus
	sev     *sevBounds
	missing bool
}

// RuleSet is an immutable compiled policy.
type RuleSet struct {
	rules    []rule
	def      rule
	required map[core.Format][]Requirement
	feeds    map[string]feedPolicy
	checks   *check.Registry
	// strict (a deployed policy file): a format without a required_scanners entry never auto-approves.
	strict bool
}

type feedPolicy struct {
	required map[core.Format][]Requirement
	eolFail  bool
	seed     *seedGate
}

type seedGate struct {
	groups []string
	until  time.Time // zero = no window
}

// admits reports whether a seed request filed by requester at filed passes the gate; an unknown filing time fails a window.
func (g *seedGate) admits(requester core.Principal, filed time.Time) bool {
	if g == nil {
		return false
	}
	if len(g.groups) > 0 && !slices.ContainsFunc(requester.Groups, func(x string) bool { return slices.Contains(g.groups, x) }) {
		return false
	}
	return g.until.IsZero() || (!filed.IsZero() && filed.Before(g.until))
}

// requestKind is the kind rules match: a seed request the feed gate does not admit counts as normal.
func (rs *RuleSet) requestKind(in core.PolicyInput) core.RequestKind {
	switch k := in.RequestKind; {
	case k == "":
		return core.RequestNormal
	case k == core.RequestSeed && !rs.feeds[in.Feed.Name].seed.admits(in.Requester, in.RequestedAt):
		return core.RequestNormal
	default:
		return k
	}
}

// Requirements are what a version of format f needs before it may auto-approve into feed.
func (rs *RuleSet) Requirements(f core.Format, feed string) []Requirement {
	if r, ok := rs.feeds[feed].required[f]; ok {
		return r
	}
	return rs.required[f]
}

// unconfigured reports a format the deployed policy has no required_scanners entry for (not enabled when it loaded).
func (rs *RuleSet) unconfigured(f core.Format, feed string) bool {
	return rs.strict && len(rs.Requirements(f, feed)) == 0
}

// Checks is the registry the rule set was validated against.
func (rs *RuleSet) Checks() *check.Registry { return rs.checks }

func (rs *RuleSet) usesBump() bool {
	return slices.ContainsFunc(rs.rules, func(r rule) bool { return len(r.bumps) > 0 })
}

// Compile parses and validates a rules document against the built-in checks, returning every problem found.
func Compile(data []byte) (*RuleSet, []error) { return CompileWith(data, nil) }

// CompileWith is Compile against reg (nil = built-in checks).
func CompileWith(data []byte, reg *check.Registry) (*RuleSet, []error) {
	if reg == nil {
		reg = builtin.Registry()
	}
	var doc fileDoc
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&doc); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, []error{errors.New("empty policy file")}
		}
		var te *yaml.TypeError
		if errors.As(err, &te) {
			out := make([]error, len(te.Errors))
			for i, e := range te.Errors {
				out[i] = errors.New(e)
			}
			return nil, out
		}
		return nil, []error{err}
	}
	var errs []error
	rs := &RuleSet{feeds: map[string]feedPolicy{}, checks: reg}
	var es []error
	rs.required, es = compileRequired("required_scanners", doc.RequiredScanners, reg)
	errs = append(errs, es...)
	for _, name := range slices.Sorted(maps.Keys(doc.Feeds)) {
		fd := doc.Feeds[name]
		var fp feedPolicy
		fp.required, es = compileRequired("feeds."+name+".required_scanners", fd.RequiredScanners, reg)
		errs = append(errs, es...)
		switch fd.EOL {
		case "", "warn":
		case "fail":
			fp.eolFail = true
		default:
			errs = append(errs, fmt.Errorf("feeds.%s.eol: %q: want warn or fail", name, fd.EOL))
		}
		if fd.Seed != nil {
			fp.seed, es = compileSeed(*fd.Seed)
			for _, e := range es {
				errs = append(errs, fmt.Errorf("feeds.%s.seed: %w", name, e))
			}
		}
		rs.feeds[name] = fp
	}
	seen := map[string]bool{}
	for i, rd := range doc.Rules {
		where := fmt.Sprintf("rules[%d]", i)
		if rd.ID != "" {
			where += " (" + rd.ID + ")"
		}
		r, es := compileRule(rd, false)
		for _, e := range es {
			errs = append(errs, fmt.Errorf("%s: %w", where, e))
		}
		if rd.ID != "" {
			if seen[rd.ID] || rd.ID == DefaultRuleID {
				errs = append(errs, fmt.Errorf("%s: duplicate or reserved id", where))
			}
			seen[rd.ID] = true
		}
		rs.rules = append(rs.rules, r)
	}
	if doc.Default == nil {
		errs = append(errs, errors.New("default rule is required"))
	} else {
		dd := *doc.Default
		if dd.ID != "" && dd.ID != DefaultRuleID {
			errs = append(errs, fmt.Errorf("default: id must be omitted or %q", DefaultRuleID))
		}
		dd.ID = DefaultRuleID
		r, es := compileRule(dd, true)
		for _, e := range es {
			errs = append(errs, fmt.Errorf("default: %w", e))
		}
		rs.def = r
	}
	if len(errs) > 0 {
		return nil, errs
	}
	return rs, nil
}

// suggestedRequired is the required_scanners entry of examples/policy/standard.yaml, quoted when one is missing.
var suggestedRequired = map[core.Format]string{
	core.FormatTerraform:       "[integrity]",
	core.FormatNPM:             "[integrity, vulnerability, malware]",
	core.FormatOCI:             "[integrity, vulnerability, eol]",
	core.FormatRaw:             "[integrity]",
	core.FormatGo:              "[integrity, vulnerability]",
	core.FormatTerraformModule: "[integrity]",
	core.FormatHelm:            "[integrity, misconfiguration]",
}

// CompileFile is Compile for a deployed policy file with every format enabled (F11).
func CompileFile(data []byte) (*RuleSet, []error) { return CompileFileWith(data, nil, nil) }

// CompileFileWith is CompileFile against reg (nil = built-in checks) for the enabled formats (nil = every format):
// required_scanners must have an entry for each enabled format. A format without one never auto-approves.
func CompileFileWith(data []byte, reg *check.Registry, enabled []core.Format) (*RuleSet, []error) {
	rs, errs := CompileWith(data, reg)
	if len(errs) > 0 {
		return nil, errs
	}
	rs.strict = true
	if enabled == nil {
		enabled = allFormats
	}
	for _, f := range enabled {
		if len(rs.required[f]) == 0 {
			errs = append(errs, fmt.Errorf("required_scanners.%s: format %s is enabled but has no entry; add the check kinds or names "+
				"a %s version needs before auto-approval under required_scanners, e.g. \"  %s: %s\", or remove %s from YARDLOCK_FORMATS (Helm: config.formats)",
				f, f, f, f, suggestedRequired[f], f))
		}
	}
	if len(errs) > 0 {
		return nil, errs
	}
	return rs, nil
}

// compileRequired resolves each entry against reg. A token that is a kind is a kind requirement (a check named like a
// kind always has that kind); otherwise it must name a check that scans the format. noop is refused.
func compileRequired(where string, m map[string][]reqDoc, reg *check.Registry) (map[core.Format][]Requirement, []error) {
	var errs []error
	out := map[core.Format][]Requirement{}
	for _, f := range slices.Sorted(maps.Keys(m)) {
		entries := m[f]
		format := core.Format(f)
		if !format.Valid() {
			errs = append(errs, fmt.Errorf("%s: unknown format %q", where, f))
			continue
		}
		if len(entries) == 0 {
			errs = append(errs, fmt.Errorf("%s.%s: empty list", where, f))
		}
		for _, e := range entries {
			bad := func(format string, a ...any) {
				errs = append(errs, fmt.Errorf("%s.%s: "+format, append([]any{where, f}, a...)...))
			}
			var q Requirement
			k := check.Kind(e.token)
			d, named := reg.Get(e.token)
			switch {
			case reg.IsKind(k):
				q = Requirement{Kind: k, Min: max(e.min, 1)}
				if n := len(reg.Providers(k, format)); n < q.Min {
					bad("%d check(s) of kind %s scan %s, %d required", n, k, f, q.Min)
					continue
				}
			case e.min > 0:
				bad("%q is not a check kind; min applies to kinds only", e.token)
				continue
			case named && d.Inert:
				bad("%s never satisfies a requirement", e.token)
				continue
			case !named:
				bad("unknown check or kind %q (checks: %s; kinds: %s)", e.token,
					strings.Join(reg.Names(), ", "), strings.Join(kindNames(reg), ", "))
				continue
			case !reg.Applies(e.token, format):
				bad("check %q does not scan %s", e.token, f)
				continue
			default:
				q = Requirement{Name: e.token}
			}
			if slices.ContainsFunc(out[format], func(x Requirement) bool { return x.Name == q.Name && x.Kind == q.Kind }) {
				bad("duplicate %q", e.token)
				continue
			}
			out[format] = append(out[format], q)
		}
	}
	return out, errs
}

func compileSeed(d seedDoc) (*seedGate, []error) {
	var errs []error
	g := &seedGate{}
	for _, x := range d.Groups {
		if strings.TrimSpace(x) == "" {
			errs = append(errs, errors.New("groups: empty group name"))
			continue
		}
		g.groups = append(g.groups, x)
	}
	if d.Until != "" {
		if t, err := time.Parse(time.DateOnly, d.Until); err == nil {
			g.until = t.AddDate(0, 0, 1)
		} else if t, err := time.Parse(time.RFC3339, d.Until); err == nil {
			g.until = t.UTC()
		} else {
			errs = append(errs, fmt.Errorf("until: %q: want YYYY-MM-DD or an RFC 3339 time", d.Until))
		}
	}
	if len(d.Groups) == 0 && d.Until == "" {
		errs = append(errs, errors.New("set groups and/or until; an open seed gate would let anyone skip review"))
	}
	return g, errs
}

func kindNames(reg *check.Registry) []string {
	var out []string
	for _, k := range reg.Kinds() {
		out = append(out, string(k))
	}
	return out
}

func compileRule(d ruleDoc, isDefault bool) (rule, []error) {
	var errs []error
	bad := func(format string, a ...any) { errs = append(errs, fmt.Errorf(format, a...)) }
	r := rule{id: d.ID, reason: d.Reason, expiresIn: d.ExpiresIn, holdFor: d.HoldFor}
	if d.ID == "" {
		bad("id is required")
	}
	switch a := action(d.Action); a {
	case actAutoApprove, actReview, actReject, actHold:
		r.action = a
	default:
		bad("action %q: want auto-approve, review, reject or hold", d.Action)
	}
	if r.action != actAutoApprove && d.ExpiresIn != nil {
		bad("expires_in only applies to auto-approve")
	}
	if r.action != actHold && d.HoldFor != nil {
		bad("hold_for only applies to hold")
	}
	w := d.When
	if isDefault && (len(w.Format)+len(w.Feed)+len(w.Package)+len(w.Bump)+len(w.Kind) > 0 ||
		w.Prerelease != nil || w.Age != nil || w.Scan != nil) {
		bad("default rule cannot have a when clause")
	}
	for _, f := range w.Format {
		if !core.Format(f).Valid() {
			bad("when.format: unknown format %q", f)
		}
		r.formats = append(r.formats, core.Format(f))
	}
	r.feeds = w.Feed
	for _, p := range w.Package {
		re, err := compileGlob(p)
		if err != nil || p == "" {
			bad("when.package: bad pattern %q", p)
			continue
		}
		r.packages = append(r.packages, re)
	}
	for _, b := range w.Bump {
		switch k := bumpKind(b); k {
		case bumpPatch, bumpMinor, bumpMajor, bumpNew:
			r.bumps = append(r.bumps, k)
		default:
			bad("when.bump: %q: want patch, minor, major or new", b)
		}
	}
	for _, k := range w.Kind {
		switch rk := core.RequestKind(k); rk {
		case core.RequestNormal, core.RequestSeed, core.RequestBreakGlass:
			r.kinds = append(r.kinds, rk)
		default:
			bad("when.kind: %q: want normal, seed or break_glass", k)
		}
	}
	r.pre = w.Prerelease
	if w.Age != nil {
		if w.Age.Min == nil && w.Age.Max == nil {
			bad("when.age: set min and/or max")
		}
		r.age = w.Age
	}
	if w.Scan != nil {
		cs, es := compileScan(*w.Scan)
		errs = append(errs, es...)
		r.scan = cs
	}
	if r.action == actHold && d.HoldFor == nil && (r.age == nil || r.age.Max == nil) {
		bad("hold needs when.age.max or hold_for to compute when to re-evaluate")
	}
	return r, errs
}

func compileScan(d scanDoc) (*compiledScan, []error) {
	var errs []error
	cs := &compiledScan{scanner: d.Scanner, missing: d.Missing}
	for _, s := range d.Status {
		switch v := core.VerdictStatus(s); v {
		case core.VerdictPass, core.VerdictWarn, core.VerdictFail, core.VerdictError:
			cs.status = append(cs.status, v)
		default:
			errs = append(errs, fmt.Errorf("when.scan.status: %q: want pass, warn, fail or error", s))
		}
	}
	if d.MaxSeverity != nil {
		b := sevBounds{min: core.SeverityUnknown, max: core.SeverityCritical}
		if d.MaxSeverity.Min == "" && d.MaxSeverity.Max == "" {
			errs = append(errs, errors.New("when.scan.max_severity: set min and/or max"))
		}
		if d.MaxSeverity.Min != "" {
			s, err := core.ParseSeverity(d.MaxSeverity.Min)
			if err != nil {
				errs = append(errs, fmt.Errorf("when.scan.max_severity.min: %q unknown", d.MaxSeverity.Min))
			}
			b.min = s
		}
		if d.MaxSeverity.Max != "" {
			s, err := core.ParseSeverity(d.MaxSeverity.Max)
			if err != nil {
				errs = append(errs, fmt.Errorf("when.scan.max_severity.max: %q unknown", d.MaxSeverity.Max))
			}
			b.max = s
		}
		if b.min > b.max {
			errs = append(errs, errors.New("when.scan.max_severity: min is above max"))
		}
		cs.sev = &b
	}
	if d.Missing && (len(cs.status) > 0 || cs.sev != nil) {
		errs = append(errs, errors.New("when.scan: missing cannot be combined with status or max_severity"))
	}
	if !d.Missing && d.Scanner == "" && len(cs.status) == 0 && cs.sev == nil {
		errs = append(errs, errors.New("when.scan: set scanner, status, max_severity or missing"))
	}
	return cs, errs
}
