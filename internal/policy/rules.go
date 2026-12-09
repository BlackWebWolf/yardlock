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
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/BlackWebWolf/yardlock/internal/core"
)

const DefaultRuleID = "default"

type fileDoc struct {
	RequiredScanners map[string][]string `yaml:"required_scanners"`
	Feeds            map[string]feedDoc  `yaml:"feeds"`
	Rules            []ruleDoc           `yaml:"rules"`
	Default          *ruleDoc            `yaml:"default"`
}

type feedDoc struct {
	RequiredScanners map[string][]string `yaml:"required_scanners"`
	EOL              string              `yaml:"eol"`
}

// ScannerFormats lists the scanners a policy may require and the formats each scans; it mirrors the scanners'
// Applies (checked in internal/app). noop is absent on purpose: it never satisfies a requirement (F11).
var ScannerFormats = map[string][]core.Format{
	"integrity":      {core.FormatTerraform, core.FormatNPM, core.FormatOCI, core.FormatRaw},
	"npm-heuristics": {core.FormatNPM},
	"trivy":          {core.FormatNPM, core.FormatOCI},
	"osv":            {core.FormatNPM},
}

var allFormats = []core.Format{core.FormatTerraform, core.FormatNPM, core.FormatOCI, core.FormatRaw}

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
	required map[core.Format][]string
	feeds    map[string]feedPolicy
}

type feedPolicy struct {
	required map[core.Format][]string
	eolFail  bool
}

// RequiredScanners is the scanner list a version of format f needs before it may auto-approve into feed.
func (rs *RuleSet) RequiredScanners(f core.Format, feed string) []string {
	if r, ok := rs.feeds[feed].required[f]; ok {
		return r
	}
	return rs.required[f]
}

func (rs *RuleSet) usesBump() bool {
	return slices.ContainsFunc(rs.rules, func(r rule) bool { return len(r.bumps) > 0 })
}

// Compile parses and validates a rules document, returning every problem found.
func Compile(data []byte) (*RuleSet, []error) {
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
	rs := &RuleSet{feeds: map[string]feedPolicy{}}
	var es []error
	rs.required, es = compileRequired("required_scanners", doc.RequiredScanners)
	errs = append(errs, es...)
	for _, name := range slices.Sorted(maps.Keys(doc.Feeds)) {
		fd := doc.Feeds[name]
		var fp feedPolicy
		fp.required, es = compileRequired("feeds."+name+".required_scanners", fd.RequiredScanners)
		errs = append(errs, es...)
		switch fd.EOL {
		case "", "warn":
		case "fail":
			fp.eolFail = true
		default:
			errs = append(errs, fmt.Errorf("feeds.%s.eol: %q: want warn or fail", name, fd.EOL))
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

// CompileFile is Compile for a deployed policy file: required_scanners must cover every format (F11).
func CompileFile(data []byte) (*RuleSet, []error) {
	rs, errs := Compile(data)
	if len(errs) > 0 {
		return nil, errs
	}
	for _, f := range allFormats {
		if len(rs.required[f]) == 0 {
			errs = append(errs, fmt.Errorf("required_scanners.%s: list the scanners a %s version needs before auto-approval", f, f))
		}
	}
	if len(errs) > 0 {
		return nil, errs
	}
	return rs, nil
}

func compileRequired(where string, m map[string][]string) (map[core.Format][]string, []error) {
	var errs []error
	out := map[core.Format][]string{}
	for _, f := range slices.Sorted(maps.Keys(m)) {
		names := m[f]
		format := core.Format(f)
		if !format.Valid() {
			errs = append(errs, fmt.Errorf("%s: unknown format %q", where, f))
			continue
		}
		if len(names) == 0 {
			errs = append(errs, fmt.Errorf("%s.%s: empty list", where, f))
		}
		for _, n := range names {
			formats, known := ScannerFormats[n]
			switch {
			case n == "noop":
				errs = append(errs, fmt.Errorf("%s.%s: noop never satisfies a requirement", where, f))
			case !known:
				errs = append(errs, fmt.Errorf("%s.%s: unknown scanner %q", where, f, n))
			case !slices.Contains(formats, format):
				errs = append(errs, fmt.Errorf("%s.%s: scanner %q does not scan %s", where, f, n, f))
			case slices.Contains(out[format], n):
				errs = append(errs, fmt.Errorf("%s.%s: duplicate scanner %q", where, f, n))
			default:
				out[format] = append(out[format], n)
			}
		}
	}
	return out, errs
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
	if isDefault && (len(w.Format)+len(w.Feed)+len(w.Package)+len(w.Bump) > 0 ||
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
