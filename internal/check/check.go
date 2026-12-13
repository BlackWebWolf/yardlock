// Package check is the registry of scan checks (ADR 0012). Every check registers a Descriptor; the worker,
// config validation, policy load and evaluation, and the vuln-db command read the registry instead of naming checks.
package check

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"os/exec"
	"regexp"
	"slices"

	"github.com/BlackWebWolf/yardlock/internal/core"
)

// Kind is what a check establishes about an artifact; policies may require a kind instead of a check name.
type Kind string

const (
	KindIntegrity     Kind = "integrity"
	KindVulnerability Kind = "vulnerability"
	KindMalware       Kind = "malware"
	KindEOL           Kind = "eol"
	KindLicense       Kind = "license"
	// KindMisconfiguration: deployment manifests checked against security rules (Helm charts).
	KindMisconfiguration Kind = "misconfiguration"
	// KindInventory lists what an artifact references (images of a Helm chart) without judging it.
	KindInventory Kind = "inventory"
)

// Setting is one environment variable a check reads, without the YARDLOCK_ prefix.
type Setting struct {
	Key     string
	Default string
	Doc     string
}

// Deps is what a constructor or DB updater gets.
type Deps struct {
	// Setting returns the configured value of a declared setting key, or its default.
	Setting func(key string) string
	// Provenance is the integrity.Source of the scan worker; nil when not available.
	Provenance any
	// Previous is the scan worker's lookup of a package's previous approved version (npmheur.PreviousLoader);
	// nil when not available.
	Previous any
	// Getenv reads the worker's own environment (external checks' env allow-list).
	Getenv func(string) string
}

// Descriptor declares a check. New builds it for the scan worker; UpdateDB, when set, refreshes its offline database
// (the only network use a check may make, outside the scan worker).
type Descriptor struct {
	Name     string
	Kinds    []Kind
	Formats  []core.Format
	Settings []Setting
	// Binaries are setting keys whose values name executables; Build fails when one is not found.
	Binaries []string
	Doc      string
	New      func(Deps) (core.Scanner, error)
	UpdateDB func(context.Context, Deps) error
	// Inert checks never satisfy a policy requirement (noop).
	Inert bool
}

// Registry is an immutable set of descriptors.
type Registry struct {
	ds    []Descriptor
	idx   map[string]int
	kinds map[Kind]bool
}

var (
	nameRE    = regexp.MustCompile(`^[a-z0-9][a-z0-9-]*$`)
	settingRE = regexp.MustCompile(`^[A-Z][A-Z0-9_]*$`)
	// ErrUnknown is returned for names that are not registered.
	ErrUnknown = errors.New("unknown check")
)

// New validates ds: unique names that fit the signed summary grammar, known formats, a constructor, kinds on every
// non-inert check, consistent shared settings, and a check named like a kind must have that kind.
func New(ds ...Descriptor) (*Registry, error) {
	r := &Registry{idx: map[string]int{}, kinds: map[Kind]bool{}}
	var errs []error
	bad := func(name, format string, a ...any) {
		errs = append(errs, fmt.Errorf("check %q: "+format, append([]any{name}, a...)...))
	}
	defaults := map[string]string{}
	for _, d := range ds {
		switch {
		case !nameRE.MatchString(d.Name) || d.Name == core.CombinedScanner:
			bad(d.Name, "invalid name")
			continue
		case slices.ContainsFunc(r.ds, func(x Descriptor) bool { return x.Name == d.Name }):
			bad(d.Name, "registered twice")
			continue
		}
		if d.New == nil {
			bad(d.Name, "no constructor")
		}
		if len(d.Formats) == 0 {
			bad(d.Name, "no formats")
		}
		for _, f := range d.Formats {
			if !f.Valid() {
				bad(d.Name, "unknown format %q", f)
			}
		}
		if len(d.Kinds) == 0 && !d.Inert {
			bad(d.Name, "no kinds")
		}
		for _, k := range d.Kinds {
			if !nameRE.MatchString(string(k)) {
				bad(d.Name, "invalid kind %q", k)
			}
			r.kinds[k] = true
		}
		for _, s := range d.Settings {
			if !settingRE.MatchString(s.Key) {
				bad(d.Name, "invalid setting %q", s.Key)
			}
			if def, ok := defaults[s.Key]; ok && def != s.Default {
				bad(d.Name, "setting %s default %q differs from another check's %q", s.Key, s.Default, def)
			}
			defaults[s.Key] = s.Default
		}
		for _, b := range d.Binaries {
			if !slices.ContainsFunc(d.Settings, func(s Setting) bool { return s.Key == b }) {
				bad(d.Name, "binary %s is not a declared setting", b)
			}
		}
		r.idx[d.Name] = len(r.ds)
		r.ds = append(r.ds, d)
	}
	for _, d := range r.ds {
		if r.kinds[Kind(d.Name)] && !slices.Contains(d.Kinds, Kind(d.Name)) {
			bad(d.Name, "is named like a kind but does not have it")
		}
	}
	if len(errs) > 0 {
		return nil, errors.Join(errs...)
	}
	return r, nil
}

// MustNew is New for the built-in set, where an invalid descriptor is a programming error.
func MustNew(ds ...Descriptor) *Registry {
	r, err := New(ds...)
	if err != nil {
		panic(err)
	}
	return r
}

// With returns a registry holding r's descriptors and ds.
func (r *Registry) With(ds ...Descriptor) (*Registry, error) {
	return New(append(slices.Clone(r.ds), ds...)...)
}

func (r *Registry) Get(name string) (Descriptor, bool) {
	i, ok := r.idx[name]
	if !ok {
		return Descriptor{}, false
	}
	return r.ds[i], true
}

// All returns the descriptors in registration order.
func (r *Registry) All() []Descriptor { return slices.Clone(r.ds) }

func (r *Registry) Names() []string {
	out := make([]string, len(r.ds))
	for i, d := range r.ds {
		out[i] = d.Name
	}
	return out
}

// IsKind reports whether some registered check declares k.
func (r *Registry) IsKind(k Kind) bool { return r.kinds[k] }

// Kinds lists every declared kind, sorted.
func (r *Registry) Kinds() []Kind { return slices.Sorted(maps.Keys(r.kinds)) }

// HasKind reports whether check name is registered, not inert, and declares k.
func (r *Registry) HasKind(name string, k Kind) bool {
	d, ok := r.Get(name)
	return ok && !d.Inert && slices.Contains(d.Kinds, k)
}

// Applies reports whether check name scans format f.
func (r *Registry) Applies(name string, f core.Format) bool {
	d, ok := r.Get(name)
	return ok && slices.Contains(d.Formats, f)
}

// Providers lists the non-inert checks of kind k that scan f.
func (r *Registry) Providers(k Kind, f core.Format) []string {
	var out []string
	for _, d := range r.ds {
		if !d.Inert && slices.Contains(d.Kinds, k) && slices.Contains(d.Formats, f) {
			out = append(out, d.Name)
		}
	}
	return out
}

// Settings lists every declared setting once, sorted by key.
func (r *Registry) Settings() []Setting {
	seen := map[string]Setting{}
	for _, d := range r.ds {
		for _, s := range d.Settings {
			if _, ok := seen[s.Key]; !ok {
				seen[s.Key] = s
			}
		}
	}
	out := make([]Setting, 0, len(seen))
	for _, k := range slices.Sorted(maps.Keys(seen)) {
		out = append(out, seen[k])
	}
	return out
}

// Resolve fills in d's setting defaults.
func (d Descriptor) Resolve(in Deps) Deps {
	get := in.Setting
	in.Setting = func(key string) string {
		if get != nil {
			if v := get(key); v != "" {
				return v
			}
		}
		for _, s := range d.Settings {
			if s.Key == key {
				return s.Default
			}
		}
		return ""
	}
	return in
}

// Build constructs the named checks in order.
func (r *Registry) Build(names []string, in Deps) ([]core.Scanner, error) {
	out := make([]core.Scanner, 0, len(names))
	for _, n := range names {
		d, ok := r.Get(n)
		if !ok {
			return nil, fmt.Errorf("%w %q", ErrUnknown, n)
		}
		dd := d.Resolve(in)
		for _, b := range d.Binaries {
			if _, err := exec.LookPath(dd.Setting(b)); err != nil {
				return nil, fmt.Errorf("check %s: %s: %w", n, b, err)
			}
		}
		s, err := d.New(dd)
		if err != nil {
			return nil, fmt.Errorf("check %s: %w", n, err)
		}
		if s.Name() != n {
			return nil, fmt.Errorf("check %s: constructor returned %q", n, s.Name())
		}
		out = append(out, s)
	}
	return out, nil
}

// Updatable filters names to the checks that have an offline database.
func (r *Registry) Updatable(names []string) []string {
	var out []string
	for _, n := range names {
		if d, ok := r.Get(n); ok && d.UpdateDB != nil {
			out = append(out, n)
		}
	}
	return out
}

// UpdateDB refreshes the offline database of check name.
func (r *Registry) UpdateDB(ctx context.Context, name string, in Deps) error {
	d, ok := r.Get(name)
	if !ok {
		return fmt.Errorf("%w %q", ErrUnknown, name)
	}
	if d.UpdateDB == nil {
		return fmt.Errorf("check %s has no offline database", name)
	}
	return d.UpdateDB(ctx, d.Resolve(in))
}
