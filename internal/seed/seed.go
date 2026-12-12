// Package seed builds a catalog seeding plan from what is already in use.
package seed

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/Masterminds/semver/v3"
	"golang.org/x/mod/module"
	gosemver "golang.org/x/mod/semver"

	"github.com/BlackWebWolf/yardlock/internal/core"
	"github.com/BlackWebWolf/yardlock/internal/lockfile"
)

const DefaultExpiry = 90 * 24 * time.Hour

var (
	DefaultRepoFeeds    = []string{"staging"}
	DefaultClusterFeeds = []string{"prod"}
	DefaultToolsFeeds   = []string{"staging"}
	defaultSkipDirs     = []string{"node_modules", ".terraform", "vendor", ".git"}
)

type Source struct {
	Kind     string `json:"kind"` // repo, cluster, tools
	Location string `json:"location"`
}

type Entry struct {
	Format   core.Format `json:"format"`
	Package  string      `json:"package"`
	Version  string      `json:"version"`
	Feeds    []string    `json:"feeds"`
	Sources  []Source    `json:"sources"`
	Warnings []string    `json:"warnings,omitempty"`
}

type Warning struct {
	Source  string `json:"source,omitempty"`
	Message string `json:"message"`
}

type Plan struct {
	GeneratedAt time.Time `json:"generated_at"`
	ExpiresAt   time.Time `json:"expires_at"`
	// Target is the last feed each request reaches; empty means the end of each entry's promotion chain.
	Target   string    `json:"target,omitempty"`
	Entries  []Entry   `json:"entries"`
	Warnings []Warning `json:"warnings,omitempty"`
}

// Repo is a local directory to walk. Name prefixes locations (default: base name of Dir).
type Repo struct {
	Name  string
	Dir   string
	Feeds []string
}

// Cluster is a file holding `kubectl get pods -A -o json` output; no cluster is contacted.
// NamespaceFeeds overrides Feeds per namespace.
type Cluster struct {
	Name           string
	File           string
	Feeds          []string
	NamespaceFeeds map[string][]string
}

type Tools struct {
	File  string
	Feeds []string
}

type Options struct {
	Repos    []Repo
	Clusters []Cluster
	Tools    *Tools
	Expiry   time.Duration // default DefaultExpiry
	Now      time.Time     // default time.Now()
	SkipDirs []string      // added to the built-in skips
	Target   string        // last feed of the chain to reach; default the end of the chain
}

type builder struct {
	entries map[string]*Entry
	warns   []Warning
	seenW   map[string]bool
}

// Build reads the configured inputs and returns the plan. It only reads files.
func Build(opts Options) (*Plan, error) {
	if opts.Expiry <= 0 {
		opts.Expiry = DefaultExpiry
	}
	if opts.Now.IsZero() {
		opts.Now = time.Now()
	}
	b := &builder{entries: map[string]*Entry{}, seenW: map[string]bool{}}
	skip := map[string]bool{}
	for _, d := range append(append([]string(nil), defaultSkipDirs...), opts.SkipDirs...) {
		skip[d] = true
	}
	for _, r := range opts.Repos {
		if err := b.walkRepo(r, skip); err != nil {
			return nil, err
		}
	}
	for _, c := range opts.Clusters {
		if err := b.readCluster(c); err != nil {
			return nil, err
		}
	}
	if opts.Tools != nil {
		if err := b.parseFile(opts.Tools.File, "tools", filepath.Base(opts.Tools.File),
			orDefault(opts.Tools.Feeds, DefaultToolsFeeds)); err != nil {
			return nil, err
		}
	}
	p := &Plan{GeneratedAt: opts.Now.UTC(), ExpiresAt: opts.Now.Add(opts.Expiry).UTC(), Target: opts.Target, Warnings: b.warns}
	for _, k := range sortedKeys(b.entries) {
		e := b.entries[k]
		sort.Strings(e.Warnings)
		sort.Slice(e.Sources, func(i, j int) bool {
			return e.Sources[i].Kind+e.Sources[i].Location < e.Sources[j].Kind+e.Sources[j].Location
		})
		p.Entries = append(p.Entries, *e)
	}
	sort.SliceStable(p.Warnings, func(i, j int) bool {
		return p.Warnings[i].Source+p.Warnings[i].Message < p.Warnings[j].Source+p.Warnings[j].Message
	})
	return p, nil
}

func (b *builder) walkRepo(r Repo, skip map[string]bool) error {
	name := r.Name
	if name == "" {
		abs, err := filepath.Abs(r.Dir)
		if err != nil {
			return err
		}
		name = filepath.Base(abs)
	}
	feeds := orDefault(r.Feeds, DefaultRepoFeeds)
	return filepath.WalkDir(r.Dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if p != r.Dir && skip[d.Name()] {
				return filepath.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() {
			return nil
		}
		if _, _, err := lockfile.Parse(d.Name(), strings.NewReader("")); errors.Is(err, lockfile.ErrUnsupported) {
			return nil
		}
		rel, err := filepath.Rel(r.Dir, p)
		if err != nil {
			return err
		}
		return b.parseFile(p, "repo", name+"/"+filepath.ToSlash(rel), feeds)
	})
}

func (b *builder) parseFile(path, kind, loc string, feeds []string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	items, warns, err := lockfile.Parse(path, f)
	if err != nil {
		b.warn(loc, "skipped unparsable file: "+err.Error())
		return nil
	}
	b.add(items, warns, Source{Kind: kind, Location: loc}, feeds)
	return nil
}

func (b *builder) warn(src, msg string) {
	k := src + "\x00" + msg
	if b.seenW[k] {
		return
	}
	b.seenW[k] = true
	b.warns = append(b.warns, Warning{Source: src, Message: msg})
}

func (b *builder) add(items []lockfile.Item, warns []lockfile.Warning, src Source, feeds []string) {
	for _, w := range warns {
		if strings.HasPrefix(w.Message, "tag without digest") || strings.HasPrefix(w.Message, "no tag or digest") {
			continue
		}
		b.warn(src.Location, strings.TrimSpace(w.Source+" "+w.Message))
	}
	for _, it := range items {
		k := string(it.Format) + "\x00" + it.Package + "\x00" + it.Version
		e := b.entries[k]
		if e == nil {
			e = &Entry{Format: it.Format, Package: it.Package, Version: it.Version, Warnings: entryWarnings(it)}
			b.entries[k] = e
		}
		e.Feeds = mergeFeeds(e.Feeds, feeds)
		if !containsSource(e.Sources, src) {
			e.Sources = append(e.Sources, src)
		}
	}
}

func entryWarnings(it lockfile.Item) []string {
	var w []string
	switch it.Format {
	case core.FormatOCI:
		if !strings.HasPrefix(it.Version, "sha256:") {
			w = append(w, "tag without digest; the digest must be resolved server-side")
		}
	case core.FormatNPM, core.FormatTerraform, core.FormatHelm:
		if v, err := semver.NewVersion(it.Version); err == nil && v.Prerelease() != "" {
			w = append(w, "pre-release version")
		}
	case core.FormatGo:
		switch {
		case module.IsPseudoVersion(it.Version):
			w = append(w, "pseudo-version (untagged commit)")
		case gosemver.Prerelease(it.Version) != "":
			w = append(w, "pre-release version")
		}
	}
	return w
}

func containsSource(ss []Source, s Source) bool {
	for _, x := range ss {
		if x == s {
			return true
		}
	}
	return false
}

func orDefault(feeds, def []string) []string {
	if len(feeds) == 0 {
		return def
	}
	return feeds
}

func mergeFeeds(a, b []string) []string {
	set := map[string]bool{}
	for _, f := range append(append([]string(nil), a...), b...) {
		set[f] = true
	}
	return sortedKeys(set)
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// Batch is one create-request body; Request.Feeds is shared by all its items.
type Batch struct {
	ExpiresAt time.Time              `json:"expires_at"`
	Request   lockfile.CreateRequest `json:"request"`
}

// Batches turns the plan into seed create-request bodies of at most lockfile.MaxItems
// items, grouped by target feeds, carrying the plan expiry. Nothing is approved here.
func (p *Plan) Batches(justification string) ([]Batch, error) {
	if strings.TrimSpace(justification) == "" {
		return nil, fmt.Errorf("%w: justification is required", core.ErrInvalid)
	}
	groups := map[string][]lockfile.Item{}
	for _, e := range p.Entries {
		k := strings.Join(e.Feeds, ",")
		if p.Target != "" {
			k = p.Target // an explicit target names the chain; entry feeds may lie beyond it
		}
		groups[k] = append(groups[k], lockfile.Item{Format: e.Format, Package: e.Package, Version: e.Version})
	}
	var out []Batch
	for _, k := range sortedKeys(groups) {
		items, feeds := groups[k], strings.Split(k, ",")
		for len(items) > 0 {
			n := min(len(items), lockfile.MaxItems)
			req, err := lockfile.ToCreateRequest(items[:n], feeds, justification)
			if err != nil {
				return nil, err
			}
			exp := p.ExpiresAt.UTC()
			req.Kind, req.ExpiresAt, req.Target = string(core.RequestSeed), &exp, p.Target
			out = append(out, Batch{ExpiresAt: p.ExpiresAt, Request: req})
			items = items[n:]
		}
	}
	return out, nil
}
